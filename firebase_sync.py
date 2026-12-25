"""
CAPT — Task 14: Firebase Realtime Database Integration
======================================================
Syncs verified Act 854 incident payloads and compliance summary metrics
from the Flask webhook backend (Task 13) to Firebase Realtime Database
(RTDB) for real-time consumption by the React Dashboard (Task 15).

Supported Backends (Auto-Selected)
----------------------------------
1. Firebase Admin SDK (`firebase_admin`):
   Used when `FIREBASE_SERVICE_ACCOUNT` points to a service account JSON
   and `FIREBASE_DB_URL` is configured (with `firebase-admin` installed).

2. Firebase RTDB REST API (`requests`):
   Zero-extra-dependency fallback using `FIREBASE_DB_URL` (and optional
   `FIREBASE_AUTH_TOKEN` for authenticated rules). Works out of the box
   with standard Firebase Realtime Database URLs and local emulators.

3. Disabled / Offline Mode:
   When `FIREBASE_DB_URL` is not set, sync operations return cleanly with
   `synced=False, mode="disabled"` so local testing never fails.

Exports
-------
- is_firebase_configured(...) -> bool
- sanitize_firebase_key(key: str) -> str
- compute_compliance_summary(records: list[dict]) -> dict
- push_incident_to_firebase(record: dict, summary: dict | None = None, ...) -> dict
- sync_pending_incidents(store_path: Path, ...) -> dict
- fetch_incidents_from_firebase(...) -> dict

Usage
-----
    python firebase_sync.py --test     # run self-test against local mock RTDB
    python firebase_sync.py --sync     # push unsynced webhook_incidents.jsonl
    python firebase_sync.py --status   # inspect Firebase configuration status
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

try:
    import firebase_admin
    from firebase_admin import credentials, db as firebase_db

    FIREBASE_ADMIN_AVAILABLE = True
except ImportError:
    FIREBASE_ADMIN_AVAILABLE = False


# ──────────────────────────────────────────────────────────────────────
#  CONFIGURATION
# ──────────────────────────────────────────────────────────────────────

INCIDENTS_NODE: str = "incidents"
SUMMARY_NODE: str = "compliance_summary"
DEFAULT_TIMEOUT: float = 4.0

# Firebase RTDB forbids `. $ # [ ] /` in node keys
_INVALID_KEY_CHARS = re.compile(r"[.$#\[\]/]")


# ──────────────────────────────────────────────────────────────────────
#  HELPERS
# ──────────────────────────────────────────────────────────────────────


def get_firebase_config(
    db_url: str | None = None,
    auth_token: str | None = None,
    service_account: str | None = None,
) -> dict:
    """Resolve Firebase settings from arguments or environment variables."""
    resolved_url = (db_url if db_url is not None else os.environ.get("FIREBASE_DB_URL", "")).strip().rstrip("/")
    resolved_token = (auth_token if auth_token is not None else os.environ.get("FIREBASE_AUTH_TOKEN", "")).strip()
    resolved_sa = (service_account if service_account is not None else os.environ.get("FIREBASE_SERVICE_ACCOUNT", "")).strip()
    return {
        "db_url": resolved_url,
        "auth_token": resolved_token,
        "service_account": resolved_sa,
    }


def is_firebase_configured(
    db_url: str | None = None,
    service_account: str | None = None,
) -> bool:
    """Return True when a Firebase RTDB URL is configured."""
    cfg = get_firebase_config(db_url=db_url, service_account=service_account)
    return bool(cfg["db_url"])


def sanitize_firebase_key(key: str) -> str:
    """Replace characters disallowed in Firebase RTDB keys with underscores."""
    cleaned = _INVALID_KEY_CHARS.sub("_", str(key).strip())
    return cleaned or "unknown_key"


def compute_compliance_summary(records: list[dict]) -> dict:
    """Compute aggregate Act 854 compliance metrics over stored records."""
    by_severity: dict[str, int] = {}
    contained = 0
    within_sla = 0
    integrity_ok = 0

    for r in records:
        inc = r.get("incident", {})
        sev = str(inc.get("severity", "UNKNOWN")).upper()
        by_severity[sev] = by_severity.get(sev, 0) + 1

        if inc.get("containment_status") == "contained":
            contained += 1
        if r.get("compliance", {}).get("within_sla_window"):
            within_sla += 1
        if r.get("webhook_metadata", {}).get("integrity_verified"):
            integrity_ok += 1

    return {
        "total_incidents": len(records),
        "contained_count": contained,
        "within_6h_sla_count": within_sla,
        "integrity_verified_count": integrity_ok,
        "by_severity": by_severity,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }


def _build_rest_url(db_url: str, node_path: str, auth_token: str = "") -> str:
    url = f"{db_url}/{node_path.lstrip('/')}.json"
    if auth_token:
        url = f"{url}?auth={auth_token}"
    return url


def _get_or_init_admin_app(db_url: str, service_account: str):
    """Initialize firebase_admin app once for the given database URL."""
    app_name = "capt_rtdb"
    try:
        return firebase_admin.get_app(app_name)
    except ValueError:
        cred = credentials.Certificate(service_account)
        return firebase_admin.initialize_app(cred, {"databaseURL": db_url}, name=app_name)


# ──────────────────────────────────────────────────────────────────────
#  FIREBASE OPERATIONS
# ──────────────────────────────────────────────────────────────────────


def push_incident_to_firebase(
    record: dict,
    summary: dict | None = None,
    db_url: str | None = None,
    auth_token: str | None = None,
    service_account: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """
    Push a verified incident record (and optional compliance summary) to
    Firebase Realtime Database.

    Returns a status dict with `synced`, `mode`, `firebase_key`, and optional `error`.
    """
    cfg = get_firebase_config(db_url=db_url, auth_token=auth_token, service_account=service_account)
    if not cfg["db_url"]:
        return {
            "synced": False,
            "mode": "disabled",
            "reason": "FIREBASE_DB_URL not set",
        }

    report_id = record.get("report_id") or record.get("incident", {}).get("incident_id", "unknown")
    fb_key = sanitize_firebase_key(report_id)
    synced_at = datetime.now(timezone.utc).isoformat()

    # Copy with updated sync metadata for the RTDB document
    fb_record = {
        **record,
        "webhook_metadata": {
            **record.get("webhook_metadata", {}),
            "firebase_synced": True,
            "firebase_synced_at_utc": synced_at,
        },
    }

    # Mode A: Firebase Admin SDK
    if cfg["service_account"] and FIREBASE_ADMIN_AVAILABLE:
        try:
            app = _get_or_init_admin_app(cfg["db_url"], cfg["service_account"])
            firebase_db.reference(f"{INCIDENTS_NODE}/{fb_key}", app=app).set(fb_record)
            if summary is not None:
                firebase_db.reference(SUMMARY_NODE, app=app).set(summary)
            return {
                "synced": True,
                "mode": "admin_sdk",
                "firebase_key": fb_key,
                "synced_at_utc": synced_at,
            }
        except Exception as exc:
            return {
                "synced": False,
                "mode": "admin_sdk",
                "firebase_key": fb_key,
                "error": str(exc),
            }

    # Mode B: Firebase RTDB REST API
    incident_url = _build_rest_url(cfg["db_url"], f"{INCIDENTS_NODE}/{fb_key}", cfg["auth_token"])
    try:
        resp = requests.put(incident_url, json=fb_record, timeout=timeout)
        if resp.status_code not in (200, 201):
            return {
                "synced": False,
                "mode": "rest_api",
                "firebase_key": fb_key,
                "status_code": resp.status_code,
                "error": resp.text,
            }

        if summary is not None:
            summary_url = _build_rest_url(cfg["db_url"], SUMMARY_NODE, cfg["auth_token"])
            requests.put(summary_url, json=summary, timeout=timeout)

        return {
            "synced": True,
            "mode": "rest_api",
            "firebase_key": fb_key,
            "status_code": resp.status_code,
            "synced_at_utc": synced_at,
        }
    except requests.RequestException as exc:
        return {
            "synced": False,
            "mode": "rest_api",
            "firebase_key": fb_key,
            "error": str(exc),
        }


def fetch_incidents_from_firebase(
    db_url: str | None = None,
    auth_token: str | None = None,
    service_account: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """Fetch stored incidents from Firebase RTDB."""
    cfg = get_firebase_config(db_url=db_url, auth_token=auth_token, service_account=service_account)
    if not cfg["db_url"]:
        return {"ok": False, "mode": "disabled", "incidents": {}}

    if cfg["service_account"] and FIREBASE_ADMIN_AVAILABLE:
        try:
            app = _get_or_init_admin_app(cfg["db_url"], cfg["service_account"])
            data = firebase_db.reference(INCIDENTS_NODE, app=app).get() or {}
            return {"ok": True, "mode": "admin_sdk", "incidents": data}
        except Exception as exc:
            return {"ok": False, "mode": "admin_sdk", "error": str(exc), "incidents": {}}

    url = _build_rest_url(cfg["db_url"], INCIDENTS_NODE, cfg["auth_token"])
    try:
        resp = requests.get(url, timeout=timeout)
        if resp.status_code == 200:
            return {"ok": True, "mode": "rest_api", "incidents": resp.json() or {}}
        return {"ok": False, "mode": "rest_api", "status_code": resp.status_code, "incidents": {}}
    except requests.RequestException as exc:
        return {"ok": False, "mode": "rest_api", "error": str(exc), "incidents": {}}


def sync_pending_incidents(
    store_path: Path,
    db_url: str | None = None,
    auth_token: str | None = None,
    service_account: str | None = None,
) -> dict:
    """
    Replay any records in `webhook_incidents.jsonl` where `firebase_synced`
    is False, updating the local JSONL store for those that succeed.
    """
    if not store_path.exists():
        return {"total": 0, "pending": 0, "synced": 0, "failed": 0, "mode": "none"}

    records: list[dict] = []
    with open(store_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))

    pending_indices = [
        i for i, r in enumerate(records)
        if not r.get("webhook_metadata", {}).get("firebase_synced", False)
    ]

    if not pending_indices:
        return {"total": len(records), "pending": 0, "synced": 0, "failed": 0, "mode": "up_to_date"}

    summary = compute_compliance_summary(records)
    synced_count = 0
    failed_count = 0
    last_mode = "disabled"

    for idx in pending_indices:
        res = push_incident_to_firebase(
            records[idx],
            summary=summary,
            db_url=db_url,
            auth_token=auth_token,
            service_account=service_account,
        )
        last_mode = res.get("mode", last_mode)
        if res.get("synced"):
            synced_count += 1
            records[idx].setdefault("webhook_metadata", {})
            records[idx]["webhook_metadata"]["firebase_synced"] = True
            records[idx]["webhook_metadata"]["firebase_synced_at_utc"] = res.get("synced_at_utc")
            records[idx]["webhook_metadata"]["firebase_mode"] = last_mode
        else:
            failed_count += 1

    if synced_count > 0:
        with open(store_path, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r, default=str) + "\n")

    return {
        "total": len(records),
        "pending": len(pending_indices),
        "synced": synced_count,
        "failed": failed_count,
        "mode": last_mode,
    }


# ──────────────────────────────────────────────────────────────────────
#  SELF-TEST (MOCK RTDB SERVER)
# ──────────────────────────────────────────────────────────────────────


def run_self_test() -> bool:
    """
    Verify Firebase RTDB REST integration against an in-process mock RTDB
    HTTP server (no live Firebase credentials required).
    """
    import threading
    from flask import Flask, jsonify, request as fb_req
    from werkzeug.serving import make_server
    from compliance_logger import build_act854_payload

    print("=" * 64)
    print("  CAPT — Firebase RTDB Sync Self-Test (Task 14)")
    print("=" * 64)

    # 1. Disabled mode check
    off_res = push_incident_to_firebase({"report_id": "TEST-1"}, db_url="")
    assert off_res["synced"] is False and off_res["mode"] == "disabled"
    print("  [1/4] Offline/disabled fallback      -> PASS ✓")

    # 2. Key sanitization check
    assert sanitize_firebase_key("ACT854.a$b#c[1]/x") == "ACT854_a_b_c_1__x"
    print("  [2/4] RTDB key sanitization          -> PASS ✓")

    # 3. Mock Firebase RTDB HTTP server
    mock_db: dict = {"incidents": {}, "compliance_summary": {}}
    mock_app = Flask("mock_rtdb")

    @mock_app.route("/incidents/<key>.json", methods=["PUT", "GET"])
    def _mock_incident(key: str):
        if fb_req.method == "PUT":
            assert fb_req.args.get("auth") == "demo-token"
            mock_db["incidents"][key] = fb_req.get_json()
            return jsonify(mock_db["incidents"][key]), 200
        return jsonify(mock_db["incidents"].get(key)), 200

    @mock_app.route("/incidents.json", methods=["GET"])
    def _mock_list():
        return jsonify(mock_db["incidents"]), 200

    @mock_app.route("/compliance_summary.json", methods=["PUT"])
    def _mock_summary():
        mock_db["compliance_summary"] = fb_req.get_json()
        return jsonify(mock_db["compliance_summary"]), 200

    srv = make_server("127.0.0.1", 0, mock_app)
    port = srv.server_port
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    try:
        db_url = f"http://127.0.0.1:{port}"
        payload = build_act854_payload({
            "incident_id": "CAPT-FB-TEST-001",
            "event_type": "modified",
            "threat_assessment": {"level": "critical", "score": 90, "is_threat": True, "summary": "test"},
            "termination": {"success": True, "method": "terminated", "detail": "ok"},
        })
        record = {
            **payload,
            "webhook_metadata": {"received_at_utc": datetime.now(timezone.utc).isoformat(), "integrity_verified": True},
        }
        summary = compute_compliance_summary([record])

        push_res = push_incident_to_firebase(
            record,
            summary=summary,
            db_url=db_url,
            auth_token="demo-token",
        )
        assert push_res["synced"] is True and push_res["mode"] == "rest_api"
        print(f"  [3/4] PUT /incidents & summary       -> PASS ✓ ({push_res['firebase_key']})")

        fetched = fetch_incidents_from_firebase(db_url=db_url, auth_token="demo-token")
        assert fetched["ok"] is True
        assert push_res["firebase_key"] in fetched["incidents"]
        assert mock_db["compliance_summary"]["contained_count"] == 1
        print("  [4/4] GET /incidents verification    -> PASS ✓")
    finally:
        srv.shutdown()

    print("─" * 64)
    print("  ✅ SELF-TEST PASSED — Firebase RTDB sync verified (Task 14)")
    print("=" * 64)
    return True


if __name__ == "__main__":
    if "--test" in sys.argv:
        sys.exit(0 if run_self_test() else 1)

    if "--sync" in sys.argv:
        store = Path(__file__).resolve().parent / "webhook_incidents.jsonl"
        res = sync_pending_incidents(store)
        print(json.dumps(res, indent=2))
        sys.exit(0)

    cfg = get_firebase_config()
    print("=" * 64)
    print("  CAPT — Firebase RTDB Sync Status")
    print("=" * 64)
    print(f"  Configured      : {is_firebase_configured()}")
    print(f"  FIREBASE_DB_URL : {cfg['db_url'] or '(not set)'}")
    print(f"  Auth Token      : {'set' if cfg['auth_token'] else '(not set)'}")
    print(f"  Admin SDK       : {'available' if FIREBASE_ADMIN_AVAILABLE else 'not installed (using REST API)'}")
    print("=" * 64)
