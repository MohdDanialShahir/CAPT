const API_BASE = import.meta.env.VITE_API_BASE_URL || "";

async function requestJson(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`HTTP ${res.status}: ${errText}`);
  }
  return res.json();
}

export function fetchHealth() {
  return requestJson("/health");
}

export function fetchIncidents({ severity = "", limit = 100 } = {}) {
  const params = new URLSearchParams();
  if (severity && severity !== "ALL") params.set("severity", severity);
  if (limit) params.set("limit", String(limit));
  const qs = params.toString();
  return requestJson(`/api/incidents${qs ? `?${qs}` : ""}`);
}

export function fetchComplianceSummary() {
  return requestJson("/api/compliance/summary");
}

export function triggerFirebaseSync() {
  return requestJson("/api/firebase/sync", { method: "POST" });
}

export function formatUtcTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function formatSlaRemaining(deadlineIso) {
  if (!deadlineIso) return { label: "N/A", expired: false };
  const diffMs = new Date(deadlineIso).getTime() - Date.now();
  if (Number.isNaN(diffMs)) return { label: "N/A", expired: false };
  if (diffMs <= 0) return { label: "SLA Expired", expired: true };
  const totalSec = Math.floor(diffMs / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  return {
    label: `${h}h ${String(m).padStart(2, "0")}m ${String(s).padStart(2, "0")}s`,
    expired: false,
  };
}

export function buildDemoDataset() {
  const now = Date.now();
  const makeIso = (offsetMs) => new Date(now + offsetMs).toISOString();
  const records = [
    {
      report_id: "ACT854-CAPT-DEMO-001-a1b2c3d4",
      forensic_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
      schema_version: "1.0.0",
      compliance: {
        framework: "Malaysian Cyber Security Act 2024 (Act 854)",
        reporting_sla_hours: 6,
        detected_at_utc: makeIso(-12 * 60 * 1000),
        report_deadline_utc: makeIso((6 * 60 - 12) * 60 * 1000),
        within_sla_window: true,
        report_generated_at_utc: makeIso(-12 * 60 * 1000),
      },
      incident: {
        incident_id: "CAPT-DEMO-001",
        event_type: "modified",
        severity: "CRITICAL",
        threat_score: 90,
        is_confirmed_threat: true,
        summary: "Hash mismatch + high entropy + size changed",
        containment_status: "contained",
      },
      endpoint: { hostname: "WIN11-LAB-VM", os: "Windows", os_release: "11" },
      affected_canary: {
        path: "C:\\Users\\Demo\\Desktop\\~CAPT_canary.docx",
        filename: "~CAPT_canary.docx",
        directory: "C:\\Users\\Demo\\Desktop",
        extension: ".docx",
        expected_sha256: "1111111111111111111111111111111111111111111111111111111111111111",
        actual_sha256: "9999999999999999999999999999999999999999999999999999999999999999",
        expected_size_bytes: 5325,
        actual_size_bytes: 4096,
        measured_entropy: 7.9341,
      },
      process_attribution: {
        pid: 14208,
        name: "python.exe",
        executable: "C:\\Python312\\python.exe",
        cmdline: ["python", "rware_simulator.py", "encrypt", "Desktop"],
        username: "DemoUser",
        attribution_status: "identified",
        attribution_method: "open_file_handle",
      },
      response_action: {
        attempted: true,
        success: true,
        method: "terminated",
        detail: "Process terminated gracefully within 5.0s",
        action_timestamp_utc: makeIso(-12 * 60 * 1000),
      },
      signals: [
        { name: "hash_mismatch", triggered: true, weight: 40, detail: "SHA-256 mismatch detected" },
        { name: "entropy_exceeded", triggered: true, weight: 25, detail: "Entropy 7.9341 >= 7.5" },
        { name: "entropy_near_max", triggered: true, weight: 10, detail: "Entropy 7.9341 >= 7.9" },
        { name: "size_changed", triggered: true, weight: 15, detail: "5,325 -> 4,096 bytes" },
      ],
      webhook_metadata: {
        received_at_utc: makeIso(-12 * 60 * 1000),
        integrity_verified: true,
        firebase_synced: true,
        firebase_mode: "rest_api",
      },
    },
    {
      report_id: "ACT854-CAPT-DEMO-002-e5f60718",
      forensic_sha256: "e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012345678",
      schema_version: "1.0.0",
      compliance: {
        framework: "Malaysian Cyber Security Act 2024 (Act 854)",
        reporting_sla_hours: 6,
        detected_at_utc: makeIso(-45 * 60 * 1000),
        report_deadline_utc: makeIso((6 * 60 - 45) * 60 * 1000),
        within_sla_window: true,
        report_generated_at_utc: makeIso(-45 * 60 * 1000),
      },
      incident: {
        incident_id: "CAPT-DEMO-002",
        event_type: "deleted",
        severity: "HIGH",
        threat_score: 50,
        is_confirmed_threat: true,
        summary: "Canary file deleted — likely ransomware or destructive action",
        containment_status: "contained",
      },
      endpoint: { hostname: "WIN11-LAB-VM", os: "Windows", os_release: "11" },
      affected_canary: {
        path: "C:\\Users\\Demo\\Documents\\~CAPT_canary.pdf",
        filename: "~CAPT_canary.pdf",
        directory: "C:\\Users\\Demo\\Documents",
        extension: ".pdf",
        expected_sha256: "2222222222222222222222222222222222222222222222222222222222222222",
        actual_sha256: "N/A (deleted)",
        expected_size_bytes: 4888,
        actual_size_bytes: 0,
        measured_entropy: 0.0,
      },
      process_attribution: {
        pid: 9812,
        name: "powershell.exe",
        executable: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        cmdline: ["powershell.exe", "-File", "cleanup_test.ps1"],
        username: "DemoUser",
        attribution_status: "suspected",
        attribution_method: "recent_process_heuristic",
      },
      response_action: {
        attempted: true,
        success: true,
        method: "killed",
        detail: "Process force-killed after 5.0s graceful timeout",
        action_timestamp_utc: makeIso(-45 * 60 * 1000),
      },
      signals: [
        { name: "file_deleted", triggered: true, weight: 50, detail: "Canary file was deleted" },
      ],
      webhook_metadata: {
        received_at_utc: makeIso(-45 * 60 * 1000),
        integrity_verified: true,
        firebase_synced: false,
        firebase_mode: "disabled",
      },
    },
  ];

  return {
    incidents: records,
    summary: {
      total_incidents: 2,
      contained_count: 2,
      within_6h_sla_count: 2,
      integrity_verified_count: 2,
      by_severity: { CRITICAL: 1, HIGH: 1 },
      generated_at_utc: makeIso(0),
    },
  };
}
