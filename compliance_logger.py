"""
CAPT — Tasks 11 & 12: Act 854 Compliance Logger & JSON Payload Generator
========================================================================
Generates structured, tamper-evident cybersecurity incident reports and
JSON webhook payloads aligned with:
  - Malaysian Cyber Security Act 2024 (Act 854) — 6-hour reporting SLA
  - NIST SP 800-61 Rev 3 — Incident Handling Guide

Responsibilities
----------------
1. Task 11 (Compliance Logging):
   - Enriches raw Watchdog detection events with Act 854 telemetry:
     detection timestamp, mandatory 6-hour reporting deadline, SLA status,
     endpoint asset info, process attribution, threat assessment, and
     containment outcome.
   - Computes a SHA-256 forensic integrity digest over the canonicalized
     report body to provide verifiable audit telemetry.
   - Appends every report to `compliance_reports.jsonl`.

2. Task 12 (JSON Incident Payload Generation):
   - Produces a standardized JSON-serializable payload ready for HTTP POST
     delivery to the Flask API webhook (Task 13) -> Firebase RTDB (Task 14)
     -> React Dashboard (Task 15).

Exports
-------
- build_act854_payload(incident: dict) -> dict
- record_compliance_incident(incident: dict, export_dir: Path | None = None) -> dict
- load_compliance_reports() -> list[dict]
- get_compliance_log_path() -> Path

Usage
-----
    python compliance_logger.py            # run self-test / demo payload generation
    python compliance_logger.py --summary  # summarize logged compliance reports
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

# ──────────────────────────────────────────────────────────────────────
#  CONFIGURATION
# ──────────────────────────────────────────────────────────────────────

SCHEMA_VERSION: str = "1.0.0"
COMPLIANCE_STANDARD: str = "Malaysian Cyber Security Act 2024 (Act 854)"
REPORTING_SLA_HOURS: int = 6

COMPLIANCE_LOG_FILENAME: str = "compliance_reports.jsonl"
COMPLIANCE_EXPORT_DIR: str = "compliance_reports"


# ──────────────────────────────────────────────────────────────────────
#  PATH HELPERS
# ──────────────────────────────────────────────────────────────────────


def _get_project_root() -> Path:
    return Path(__file__).resolve().parent


def get_compliance_log_path() -> Path:
    """Return path to the append-only Act 854 compliance JSONL log."""
    return _get_project_root() / COMPLIANCE_LOG_FILENAME


def get_compliance_export_dir() -> Path:
    """Return directory path for standalone JSON incident report files."""
    return _get_project_root() / COMPLIANCE_EXPORT_DIR


# ──────────────────────────────────────────────────────────────────────
#  TIME & FORENSIC INTEGRITY HELPERS
# ──────────────────────────────────────────────────────────────────────


def _parse_iso_timestamp(ts: str | None) -> datetime:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    if not ts:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _compute_forensic_digest(payload_body: dict) -> str:
    """
    Compute a deterministic SHA-256 digest over a canonical JSON body
    for tamper-evident Act 854 audit telemetry.
    """
    canonical = json.dumps(payload_body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ──────────────────────────────────────────────────────────────────────
#  TASK 12: JSON INCIDENT PAYLOAD BUILDER
# ──────────────────────────────────────────────────────────────────────


def build_act854_payload(incident: dict) -> dict:
    """
    Transform a Watchdog incident dictionary into an Act 854 compliant
    JSON payload suitable for audit logging and HTTP POST webhook delivery.

    Parameters
    ----------
    incident : dict
        Raw incident dict produced by `watchdog_monitor.py`.

    Returns
    -------
    dict
        Standardized compliance and webhook payload.
    """
    detected_dt = _parse_iso_timestamp(incident.get("timestamp"))
    deadline_dt = detected_dt + timedelta(hours=REPORTING_SLA_HOURS)
    now_dt = datetime.now(timezone.utc)
    remaining_seconds = max(0, int((deadline_dt - now_dt).total_seconds()))

    incident_id = incident.get("incident_id", f"CAPT-{int(now_dt.timestamp() * 1000)}")
    threat = incident.get("threat_assessment", {})
    proc = incident.get("process_attribution", {})
    canary = incident.get("canary_file", {})
    host = incident.get("platform", {})
    termination = incident.get("termination") or {}

    # Determine containment status
    if termination.get("success"):
        containment_status = (
            "simulated_containment"
            if termination.get("method") == "dry_run"
            else "contained"
        )
    elif termination.get("method") == "skipped":
        containment_status = "blocked_by_safeguard"
    elif termination:
        containment_status = "containment_failed"
    else:
        containment_status = "detected_only"

    # Assemble canonical payload body (hashed for forensic integrity)
    body = {
        "schema_version": SCHEMA_VERSION,
        "compliance": {
            "framework": COMPLIANCE_STANDARD,
            "reporting_sla_hours": REPORTING_SLA_HOURS,
            "detected_at_utc": detected_dt.isoformat(),
            "report_deadline_utc": deadline_dt.isoformat(),
            "sla_remaining_seconds": remaining_seconds,
            "within_sla_window": now_dt <= deadline_dt,
            "report_generated_at_utc": now_dt.isoformat(),
        },
        "incident": {
            "incident_id": incident_id,
            "event_type": incident.get("event_type", "unknown"),
            "severity": str(threat.get("level", "unknown")).upper(),
            "threat_score": threat.get("score", 0),
            "is_confirmed_threat": bool(threat.get("is_threat", False)),
            "summary": threat.get("summary", ""),
            "containment_status": containment_status,
        },
        "endpoint": {
            "hostname": host.get("hostname", platform.node()),
            "os": host.get("system", platform.system()),
            "os_release": host.get("release", platform.release()),
        },
        "affected_canary": {
            "path": canary.get("path", ""),
            "filename": canary.get("filename", ""),
            "directory": canary.get("directory", ""),
            "extension": canary.get("extension", ""),
            "moved_to": canary.get("moved_to"),
            "expected_sha256": threat.get("expected_sha256", ""),
            "actual_sha256": threat.get("actual_sha256", ""),
            "expected_size_bytes": threat.get("expected_size", 0),
            "actual_size_bytes": threat.get("actual_size", 0),
            "measured_entropy": threat.get("current_entropy", 0.0),
        },
        "process_attribution": {
            "pid": proc.get("pid"),
            "name": proc.get("name"),
            "executable": proc.get("exe"),
            "cmdline": proc.get("cmdline"),
            "username": proc.get("username"),
            "attribution_status": proc.get("status", "unknown"),
            "attribution_method": proc.get("attribution_method", "none"),
        },
        "response_action": {
            "attempted": bool(termination),
            "success": bool(termination.get("success", False)),
            "method": termination.get("method", "none"),
            "detail": termination.get("detail", "No termination triggered"),
            "action_timestamp_utc": termination.get("timestamp"),
        },
        "signals": threat.get("signals", []),
    }

    digest = _compute_forensic_digest(body)
    report_id = f"ACT854-{incident_id}-{digest[:8]}"

    return {
        "report_id": report_id,
        "forensic_sha256": digest,
        **body,
    }


# ──────────────────────────────────────────────────────────────────────
#  TASK 11: COMPLIANCE LOGGING & EXPORT
# ──────────────────────────────────────────────────────────────────────


def record_compliance_incident(
    incident: dict,
    export_individual_json: bool = True,
) -> dict:
    """
    Build an Act 854 compliance payload, append it to the JSONL audit log,
    and optionally write a standalone JSON report file for submission/API use.

    Returns the complete compliance payload dict.
    """
    payload = build_act854_payload(incident)

    # Append to JSONL audit log
    log_path = get_compliance_log_path()
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, default=str) + "\n")

    # Optionally export standalone JSON file
    if export_individual_json:
        export_dir = get_compliance_export_dir()
        export_dir.mkdir(parents=True, exist_ok=True)
        report_file = export_dir / f"{payload['report_id']}.json"
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, default=str)
        payload["exported_file"] = str(report_file)

    return payload


def load_compliance_reports() -> list[dict]:
    """Load all compliance reports from the JSONL audit log."""
    log_path = get_compliance_log_path()
    if not log_path.exists():
        return []

    reports: list[dict] = []
    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                reports.append(json.loads(line))
    return reports


def verify_report_integrity(payload: dict) -> bool:
    """
    Verify that a compliance payload has not been altered after generation
    by recomputing its SHA-256 forensic digest.
    """
    stored_digest = payload.get("forensic_sha256", "")
    if not stored_digest:
        return False

    body = {
        k: v
        for k, v in payload.items()
        if k not in ("report_id", "forensic_sha256", "exported_file", "webhook_metadata")
    }
    return _compute_forensic_digest(body) == stored_digest


# ──────────────────────────────────────────────────────────────────────
#  TASK 13 INTEGRATION: WEBHOOK DELIVERY CLIENT
# ──────────────────────────────────────────────────────────────────────

DEFAULT_WEBHOOK_URL: str = os.environ.get(
    "CAPT_WEBHOOK_URL",
    "http://127.0.0.1:5000/api/incidents",
)


def send_to_webhook(
    payload: dict,
    webhook_url: str | None = None,
    api_key: str | None = None,
    timeout: float = 3.0,
) -> dict:
    """
    Fail-safe HTTP POST of an Act 854 compliance payload to the Flask webhook.
    Never raises on network errors so endpoint monitoring keeps running.
    """
    if not REQUESTS_AVAILABLE:
        return {"sent": False, "error": "requests library not installed"}

    target_url = webhook_url or DEFAULT_WEBHOOK_URL
    headers = {"Content-Type": "application/json"}
    key = api_key if api_key is not None else os.environ.get("CAPT_API_KEY")
    if key:
        headers["X-API-Key"] = key

    wire_payload = {k: v for k, v in payload.items() if k != "exported_file"}

    try:
        resp = requests.post(target_url, json=wire_payload, headers=headers, timeout=timeout)
        return {
            "sent": resp.status_code in (200, 201),
            "status_code": resp.status_code,
            "response": resp.json() if resp.headers.get("Content-Type", "").startswith("application/json") else resp.text,
        }
    except requests.RequestException as exc:
        return {"sent": False, "error": str(exc)}


# ──────────────────────────────────────────────────────────────────────
#  REPORTING / CLI
# ──────────────────────────────────────────────────────────────────────


def print_compliance_summary() -> None:
    """Print an Act 854 compliance summary of all logged incidents."""
    reports = load_compliance_reports()
    print("=" * 64)
    print("  CAPT — Act 854 Compliance Summary")
    print("=" * 64)
    print(f"  Log file      : {get_compliance_log_path()}")
    print(f"  Total reports : {len(reports)}")

    if not reports:
        print("  No compliance reports logged yet.")
        print("=" * 64)
        return

    contained = sum(
        1 for r in reports
        if r.get("incident", {}).get("containment_status") == "contained"
    )
    within_sla = sum(
        1 for r in reports
        if r.get("compliance", {}).get("within_sla_window")
    )
    intact_integrity = sum(1 for r in reports if verify_report_integrity(r))

    print(f"  Contained     : {contained}/{len(reports)}")
    print(f"  Within 6h SLA : {within_sla}/{len(reports)}")
    print(f"  Audit intact  : {intact_integrity}/{len(reports)}")
    print("─" * 64)

    for r in reports[-5:]:
        inc = r.get("incident", {})
        comp = r.get("compliance", {})
        print(
            f"  • {r['report_id']} | {inc.get('severity')} | "
            f"{inc.get('containment_status')} | SLA deadline: {comp.get('report_deadline_utc')}"
        )
    print("=" * 64)


def run_self_test() -> bool:
    """
    Demonstrate and verify Tasks 11 & 12:
      1. Create a sample incident dict (matching Watchdog output)
      2. Generate Act 854 compliance payload + forensic SHA-256 digest
      3. Verify 6-hour SLA deadline & tamper-evident integrity check
      4. Clean up temporary test files
    """
    print("=" * 64)
    print("  CAPT — Act 854 Compliance Logger Self-Test (Tasks 11 & 12)")
    print("=" * 64)

    sample_incident = {
        "incident_id": "CAPT-DEMO-001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "modified",
        "canary_file": {
            "path": "D:\\UoP\\FYP_Project\\CAPT\\test_sandbox\\Desktop\\~CAPT_canary.docx",
            "filename": "~CAPT_canary.docx",
            "directory": "D:\\UoP\\FYP_Project\\CAPT\\test_sandbox\\Desktop",
            "extension": ".docx",
        },
        "process_attribution": {
            "pid": 4321,
            "name": "python.exe",
            "exe": "C:\\Python312\\python.exe",
            "cmdline": ["python", "test_script.py"],
            "username": "User",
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
            "current_entropy": 7.9412,
            "signals": [
                {"name": "hash_mismatch", "triggered": True, "weight": 40, "detail": "Hash changed"},
                {"name": "entropy_exceeded", "triggered": True, "weight": 25, "detail": "7.9412 >= 7.5"},
            ],
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "hostname": platform.node(),
        },
        "termination": {
            "success": True,
            "pid": 4321,
            "process_name": "python.exe",
            "method": "terminated",
            "detail": "Process terminated gracefully within 5.0s",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    }

    # Build payload (without persisting demo into real logs)
    payload = build_act854_payload(sample_incident)
    integrity_ok = verify_report_integrity(payload)

    # Verify tamper detection works
    tampered = json.loads(json.dumps(payload))
    tampered["incident"]["severity"] = "LOW"
    tamper_detected = not verify_report_integrity(tampered)

    print(f"\n  Report ID        : {payload['report_id']}")
    print(f"  Framework        : {payload['compliance']['framework']}")
    print(f"  Detected (UTC)   : {payload['compliance']['detected_at_utc']}")
    print(f"  6h Deadline (UTC): {payload['compliance']['report_deadline_utc']}")
    print(f"  Within SLA       : {payload['compliance']['within_sla_window']}")
    print(f"  Containment      : {payload['incident']['containment_status']}")
    print(f"  Forensic SHA-256 : {payload['forensic_sha256'][:24]}...")
    print(f"  Integrity Check  : {'PASS ✓' if integrity_ok else 'FAIL ✗'}")
    print(f"  Tamper Detection : {'PASS ✓' if tamper_detected else 'FAIL ✗'}")

    print("\n  Sample JSON Payload (ready for Task 13 Flask Webhook):")
    print("─" * 64)
    print(json.dumps(payload, indent=2))
    print("─" * 64)

    passed = integrity_ok and tamper_detected
    print(f"  {'✅ SELF-TEST PASSED' if passed else '❌ SELF-TEST FAILED'}")
    print("=" * 64)
    return passed


if __name__ == "__main__":
    if "--summary" in sys.argv:
        print_compliance_summary()
        sys.exit(0)

    ok = run_self_test()
    sys.exit(0 if ok else 1)
