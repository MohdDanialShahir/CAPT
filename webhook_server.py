"""
CAPT — Task 13: Flask API Webhook Server
=========================================
Receives, verifies, stores, and serves Act 854 JSON incident payloads
sent by the CAPT endpoint Watchdog agent (Tasks 6–12).

This forms the Backend Layer ingestion service that bridges endpoint
detections to Firebase Realtime Database (Task 14) and the React
Dashboard (Task 15).

Endpoints
---------
- GET  /health                    -> service status, incident count & Firebase status
- POST /api/incidents             -> ingest, verify & sync Act 854 JSON payload
- GET  /api/incidents             -> list stored incidents (?severity=, ?limit=)
- GET  /api/incidents/<report_id> -> fetch a single incident report
- GET  /api/compliance/summary    -> Act 854 SLA & containment metrics
- POST /api/firebase/sync         -> replay any unsynced incidents to Firebase RTDB

Security & Integrity
--------------------
- Recomputes the SHA-256 forensic digest via `verify_report_integrity()`
  and rejects tampered payloads with HTTP 422.
- Supports optional `X-API-Key` authentication when `CAPT_API_KEY` is set
  in the environment.

Usage
-----
    python webhook_server.py                # start Flask server on 127.0.0.1:5000
    python webhook_server.py --port 5050    # custom port
    python webhook_server.py --test         # run automated API self-test
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, request

from compliance_logger import (
    SCHEMA_VERSION,
    build_act854_payload,
    verify_report_integrity,
)
from firebase_sync import (
    compute_compliance_summary,
    is_firebase_configured,
    push_incident_to_firebase,
    sync_pending_incidents,
)

# ──────────────────────────────────────────────────────────────────────
#  CONFIGURATION
# ──────────────────────────────────────────────────────────────────────

DEFAULT_HOST: str = os.environ.get("CAPT_WEBHOOK_HOST", "127.0.0.1")
DEFAULT_PORT: int = int(os.environ.get("CAPT_WEBHOOK_PORT", "5000"))
WEBHOOK_STORE_FILENAME: str = "webhook_incidents.jsonl"

REQUIRED_PAYLOAD_KEYS: tuple[str, ...] = (
    "report_id",
    "forensic_sha256",
    "compliance",
    "incident",
    "endpoint",
)


# ──────────────────────────────────────────────────────────────────────
#  STORAGE HELPERS
# ──────────────────────────────────────────────────────────────────────


def get_webhook_store_path(store_path: Path | None = None) -> Path:
    """Return path to the backend JSONL incident store."""
    if store_path is not None:
        return store_path
    return Path(__file__).resolve().parent / WEBHOOK_STORE_FILENAME


def _load_stored_incidents(store_path: Path) -> list[dict]:
    """Load all persisted incident payloads from the JSONL store."""
    if not store_path.exists():
        return []
    records: list[dict] = []
    with open(store_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def _append_stored_incident(store_path: Path, record: dict) -> None:
    """Append a verified incident record to the JSONL store."""
    store_path.parent.mkdir(parents=True, exist_ok=True)
    with open(store_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, default=str) + "\n")


# ──────────────────────────────────────────────────────────────────────
#  FLASK APPLICATION FACTORY
# ──────────────────────────────────────────────────────────────────────


def create_app(
    store_path: Path | None = None,
    api_key: str | None = None,
    firebase_db_url: str | None = None,
    firebase_auth_token: str | None = None,
) -> Flask:
    """
    Create and configure the CAPT Flask webhook application.

    Parameters
    ----------
    store_path : Path, optional
        Custom JSONL file path for storing received incidents (useful for tests).
    api_key : str, optional
        Optional shared secret required in the `X-API-Key` header on POST.
        Falls back to `CAPT_API_KEY` environment variable if None.
    firebase_db_url : str, optional
        Override `FIREBASE_DB_URL` for RTDB sync (useful for tests).
    firebase_auth_token : str, optional
        Override `FIREBASE_AUTH_TOKEN` for RTDB REST calls.
    """
    app = Flask(__name__)
    resolved_store = get_webhook_store_path(store_path)
    configured_key = api_key if api_key is not None else os.environ.get("CAPT_API_KEY")

    @app.after_request
    def _add_cors_headers(response):
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-API-Key"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        return response

    @app.get("/health")
    def health():
        records = _load_stored_incidents(resolved_store)
        return jsonify({
            "status": "ok",
            "service": "CAPT Webhook API",
            "schema_version": SCHEMA_VERSION,
            "stored_incidents": len(records),
            "firebase_configured": is_firebase_configured(db_url=firebase_db_url),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }), 200

    @app.route("/api/incidents", methods=["POST", "OPTIONS"])
    def ingest_incident():
        if request.method == "OPTIONS":
            return ("", 204)

        # Optional API key check
        if configured_key:
            provided = request.headers.get("X-API-Key", "")
            if provided != configured_key:
                return jsonify({"error": "Unauthorized: invalid or missing X-API-Key"}), 401

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON body; expected a JSON object"}), 400

        missing = [k for k in REQUIRED_PAYLOAD_KEYS if k not in payload]
        if missing:
            return jsonify({
                "error": "Missing required payload fields",
                "missing_fields": missing,
            }), 400

        # Verify forensic integrity hash from Task 11/12
        if not verify_report_integrity(payload):
            return jsonify({
                "error": "Forensic integrity verification failed (SHA-256 mismatch)",
                "report_id": payload.get("report_id"),
            }), 422

        received_at = datetime.now(timezone.utc).isoformat()
        existing_records = _load_stored_incidents(resolved_store)
        record = {
            **payload,
            "webhook_metadata": {
                "received_at_utc": received_at,
                "integrity_verified": True,
                "firebase_synced": False,
            },
        }
        updated_summary = compute_compliance_summary([*existing_records, record])
        fb_result = push_incident_to_firebase(
            record,
            summary=updated_summary,
            db_url=firebase_db_url,
            auth_token=firebase_auth_token,
        )
        record["webhook_metadata"]["firebase_synced"] = bool(fb_result.get("synced"))
        record["webhook_metadata"]["firebase_mode"] = fb_result.get("mode", "disabled")
        if fb_result.get("synced"):
            record["webhook_metadata"]["firebase_synced_at_utc"] = fb_result.get("synced_at_utc")

        _append_stored_incident(resolved_store, record)

        return jsonify({
            "status": "accepted",
            "report_id": payload["report_id"],
            "incident_id": payload.get("incident", {}).get("incident_id"),
            "integrity_verified": True,
            "firebase_synced": record["webhook_metadata"]["firebase_synced"],
            "firebase_mode": record["webhook_metadata"]["firebase_mode"],
            "received_at_utc": received_at,
        }), 201

    @app.get("/api/incidents")
    def list_incidents():
        records = _load_stored_incidents(resolved_store)

        severity = request.args.get("severity")
        if severity:
            sev_upper = severity.upper()
            records = [
                r for r in records
                if str(r.get("incident", {}).get("severity", "")).upper() == sev_upper
            ]

        limit_param = request.args.get("limit")
        if limit_param is not None:
            try:
                limit = max(1, int(limit_param))
                records = records[-limit:]
            except ValueError:
                return jsonify({"error": "Invalid 'limit' query parameter"}), 400

        # Return newest first for dashboard convenience
        ordered = list(reversed(records))
        return jsonify({
            "count": len(ordered),
            "incidents": ordered,
        }), 200

    @app.get("/api/incidents/<report_id>")
    def get_incident(report_id: str):
        records = _load_stored_incidents(resolved_store)
        for r in records:
            if r.get("report_id") == report_id:
                return jsonify(r), 200
        return jsonify({"error": "Incident report not found", "report_id": report_id}), 404

    @app.get("/api/compliance/summary")
    def compliance_summary():
        records = _load_stored_incidents(resolved_store)
        return jsonify(compute_compliance_summary(records)), 200

    @app.post("/api/firebase/sync")
    def firebase_sync_pending():
        if configured_key:
            provided = request.headers.get("X-API-Key", "")
            if provided != configured_key:
                return jsonify({"error": "Unauthorized: invalid or missing X-API-Key"}), 401
        res = sync_pending_incidents(
            resolved_store,
            db_url=firebase_db_url,
            auth_token=firebase_auth_token,
        )
        return jsonify(res), 200

    return app


# ──────────────────────────────────────────────────────────────────────
#  SELF-TEST
# ──────────────────────────────────────────────────────────────────────


def run_self_test() -> bool:
    """
    Exercise all Flask webhook endpoints using Flask's test client:
      1. GET  /health
      2. POST /api/incidents (valid payload -> 201)
      3. POST /api/incidents (tampered payload -> 422)
      4. POST /api/incidents (invalid payload -> 400)
      5. GET  /api/incidents & /api/incidents/<id> & /api/compliance/summary
      6. Clean up temporary test store
    """
    import tempfile

    print("=" * 64)
    print("  CAPT — Flask API Webhook Self-Test (Task 13)")
    print("=" * 64)

    with tempfile.TemporaryDirectory() as tmpdir:
        test_store = Path(tmpdir) / "test_webhook_incidents.jsonl"
        app = create_app(store_path=test_store)
        client = app.test_client()

        # 1. Health check
        r_health = client.get("/health")
        assert r_health.status_code == 200, f"Health failed: {r_health.status_code}"
        print(f"  [1/5] GET  /health                 -> {r_health.status_code} OK")

        # Build a valid Act 854 payload
        sample_incident = {
            "incident_id": "CAPT-WEBHOOK-TEST-001",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "modified",
            "canary_file": {
                "path": "D:\\UoP\\FYP_Project\\CAPT\\test_sandbox\\Desktop\\~CAPT_canary.docx",
                "filename": "~CAPT_canary.docx",
                "directory": "D:\\UoP\\FYP_Project\\CAPT\\test_sandbox\\Desktop",
                "extension": ".docx",
            },
            "process_attribution": {
                "pid": 5678,
                "name": "python.exe",
                "status": "identified",
                "attribution_method": "open_file_handle",
            },
            "threat_assessment": {
                "level": "critical",
                "score": 90,
                "is_threat": True,
                "summary": "Hash mismatch + high entropy + size changed",
                "expected_sha256": "a" * 64,
                "actual_sha256": "b" * 64,
                "expected_size": 5325,
                "actual_size": 4096,
                "current_entropy": 7.93,
                "signals": [],
            },
            "platform": {"system": "Windows", "release": "11", "hostname": "TEST-VM"},
            "termination": {
                "success": True,
                "method": "terminated",
                "detail": "Process terminated gracefully",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        }
        valid_payload = build_act854_payload(sample_incident)

        # 2. Valid POST
        r_post = client.post("/api/incidents", json=valid_payload)
        assert r_post.status_code == 201, f"Valid POST failed: {r_post.get_json()}"
        print(f"  [2/5] POST /api/incidents (valid)  -> {r_post.status_code} Created ({valid_payload['report_id']})")

        # 3. Tampered POST
        tampered = json.loads(json.dumps(valid_payload))
        tampered["incident"]["severity"] = "LOW"
        r_tamper = client.post("/api/incidents", json=tampered)
        assert r_tamper.status_code == 422, f"Tampered POST expected 422, got {r_tamper.status_code}"
        print(f"  [3/5] POST /api/incidents (tamper) -> {r_tamper.status_code} Rejected (SHA-256 mismatch)")

        # 4. Missing fields POST
        r_bad = client.post("/api/incidents", json={"incident": {}})
        assert r_bad.status_code == 400, f"Bad POST expected 400, got {r_bad.status_code}"
        print(f"  [4/5] POST /api/incidents (bad)    -> {r_bad.status_code} Bad Request")

        # 5. GET list, detail, summary, and sync endpoint
        r_list = client.get("/api/incidents?severity=CRITICAL")
        r_one = client.get(f"/api/incidents/{valid_payload['report_id']}")
        r_sum = client.get("/api/compliance/summary")
        r_sync = client.post("/api/firebase/sync")

        assert r_list.status_code == 200 and r_list.get_json()["count"] == 1
        assert r_one.status_code == 200 and r_one.get_json()["report_id"] == valid_payload["report_id"]
        assert r_sum.status_code == 200 and r_sum.get_json()["contained_count"] == 1
        assert r_sync.status_code == 200 and r_sync.get_json()["pending"] == 1
        print(f"  [5/5] GET  /api/incidents, summary & sync -> 200 OK (1 verified & contained)")

    print("─" * 64)
    print("  ✅ SELF-TEST PASSED — Flask webhook verified (Task 13)")
    print("=" * 64)
    return True


# ──────────────────────────────────────────────────────────────────────
#  CLI ENTRY POINT
# ──────────────────────────────────────────────────────────────────────


def _parse_arg_value(flag: str, default: str | None = None) -> str | None:
    if flag in sys.argv:
        idx = sys.argv.index(flag)
        if idx + 1 < len(sys.argv):
            return sys.argv[idx + 1]
    return default


if __name__ == "__main__":
    if "--test" in sys.argv:
        ok = run_self_test()
        sys.exit(0 if ok else 1)

    host = _parse_arg_value("--host", DEFAULT_HOST)
    port = int(_parse_arg_value("--port", str(DEFAULT_PORT)))

    print("=" * 64)
    print("  CAPT — Flask API Webhook Server (Task 13)")
    print(f"  Listening : http://{host}:{port}")
    print(f"  Store     : {get_webhook_store_path()}")
    print("  Endpoints : GET /health | POST/GET /api/incidents | GET /api/compliance/summary")
    print("=" * 64)

    app = create_app()
    app.run(host=host, port=port, debug=False)
