const API_BASE = import.meta.env.VITE_API_BASE_URL || "";

export const ENTROPY_THRESHOLD = 7.5;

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
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function formatShortTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().slice(11, 19) + "Z";
}

export function formatSlaRemaining(deadlineIso) {
  if (!deadlineIso) return { label: "N/A", expired: false, urgent: false };
  const diffMs = new Date(deadlineIso).getTime() - Date.now();
  if (Number.isNaN(diffMs)) return { label: "N/A", expired: false, urgent: false };
  if (diffMs <= 0) return { label: "EXPIRED", expired: true, urgent: true };
  const totalSec = Math.floor(diffMs / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  return {
    label: `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`,
    expired: false,
    urgent: h < 1,
  };
}

export function downloadIncidentJson(report) {
  if (!report) return;
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${report.report_id || "incident"}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export function buildDemoDataset() {
  const now = Date.now();
  const makeIso = (offsetMs) => new Date(now + offsetMs).toISOString();
  const records = [
    {
      report_id: "ACT854-CAPT-1798185029-a1b2c3d4",
      forensic_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
      schema_version: "1.0.0",
      compliance: {
        framework: "Malaysian Cyber Security Act 2024 (Act 854)",
        reporting_sla_hours: 6,
        detected_at_utc: makeIso(-8 * 60 * 1000),
        report_deadline_utc: makeIso((6 * 60 - 8) * 60 * 1000),
        within_sla_window: true,
        report_generated_at_utc: makeIso(-8 * 60 * 1000),
      },
      incident: {
        incident_id: "CAPT-1798185029",
        event_type: "modified",
        severity: "CRITICAL",
        threat_score: 90,
        is_confirmed_threat: true,
        summary: "Hash mismatch + high entropy + size changed",
        containment_status: "contained",
      },
      endpoint: { hostname: "WIN11-LAB-VM01", os: "Windows", os_release: "11" },
      affected_canary: {
        path: "C:\\Users\\Operator\\Desktop\\~CAPT_canary.docx",
        filename: "~CAPT_canary.docx",
        directory: "C:\\Users\\Operator\\Desktop",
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
        username: "Operator",
        attribution_status: "identified",
        attribution_method: "open_file_handle",
      },
      response_action: {
        attempted: true,
        success: true,
        method: "terminated",
        detail: "Process terminated gracefully within 5.0s",
        action_timestamp_utc: makeIso(-8 * 60 * 1000),
      },
      signals: [
        { name: "hash_mismatch", triggered: true, weight: 40, detail: "SHA-256 mismatch detected" },
        { name: "entropy_exceeded", triggered: true, weight: 25, detail: "Entropy 7.9341 >= 7.5" },
        { name: "entropy_near_max", triggered: true, weight: 10, detail: "Entropy 7.9341 >= 7.9" },
        { name: "size_changed", triggered: true, weight: 15, detail: "5,325 -> 4,096 bytes" },
      ],
      webhook_metadata: {
        received_at_utc: makeIso(-8 * 60 * 1000),
        integrity_verified: true,
        firebase_synced: true,
        firebase_mode: "rest_api",
      },
    },
    {
      report_id: "ACT854-CAPT-1798184110-e5f60718",
      forensic_sha256: "e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012345678",
      schema_version: "1.0.0",
      compliance: {
        framework: "Malaysian Cyber Security Act 2024 (Act 854)",
        reporting_sla_hours: 6,
        detected_at_utc: makeIso(-37 * 60 * 1000),
        report_deadline_utc: makeIso((6 * 60 - 37) * 60 * 1000),
        within_sla_window: true,
        report_generated_at_utc: makeIso(-37 * 60 * 1000),
      },
      incident: {
        incident_id: "CAPT-1798184110",
        event_type: "modified",
        severity: "CRITICAL",
        threat_score: 80,
        is_confirmed_threat: true,
        summary: "Hash mismatch + high entropy + size changed",
        containment_status: "contained",
      },
      endpoint: { hostname: "WIN11-LAB-VM01", os: "Windows", os_release: "11" },
      affected_canary: {
        path: "C:\\Users\\Operator\\Documents\\~CAPT_canary.xlsx",
        filename: "~CAPT_canary.xlsx",
        directory: "C:\\Users\\Operator\\Documents",
        extension: ".xlsx",
        expected_sha256: "3333333333333333333333333333333333333333333333333333333333333333",
        actual_sha256: "7777777777777777777777777777777777777777777777777777777777777777",
        expected_size_bytes: 6013,
        actual_size_bytes: 6208,
        measured_entropy: 7.8412,
      },
      process_attribution: {
        pid: 11844,
        name: "python.exe",
        executable: "C:\\Python312\\python.exe",
        cmdline: ["python", "rware_simulator.py", "encrypt", "Documents"],
        username: "Operator",
        attribution_status: "identified",
        attribution_method: "open_file_handle",
      },
      response_action: {
        attempted: true,
        success: true,
        method: "killed",
        detail: "Process force-killed after 5.0s graceful timeout",
        action_timestamp_utc: makeIso(-37 * 60 * 1000),
      },
      signals: [
        { name: "hash_mismatch", triggered: true, weight: 40, detail: "SHA-256 mismatch detected" },
        { name: "entropy_exceeded", triggered: true, weight: 25, detail: "Entropy 7.8412 >= 7.5" },
        { name: "size_changed", triggered: true, weight: 15, detail: "6,013 -> 6,208 bytes" },
      ],
      webhook_metadata: {
        received_at_utc: makeIso(-37 * 60 * 1000),
        integrity_verified: true,
        firebase_synced: true,
        firebase_mode: "rest_api",
      },
    },
    {
      report_id: "ACT854-CAPT-1798182904-9c8d7e6f",
      forensic_sha256: "9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d",
      schema_version: "1.0.0",
      compliance: {
        framework: "Malaysian Cyber Security Act 2024 (Act 854)",
        reporting_sla_hours: 6,
        detected_at_utc: makeIso(-104 * 60 * 1000),
        report_deadline_utc: makeIso((6 * 60 - 104) * 60 * 1000),
        within_sla_window: true,
        report_generated_at_utc: makeIso(-104 * 60 * 1000),
      },
      incident: {
        incident_id: "CAPT-1798182904",
        event_type: "deleted",
        severity: "HIGH",
        threat_score: 50,
        is_confirmed_threat: true,
        summary: "Canary file deleted — likely ransomware or destructive action",
        containment_status: "contained",
      },
      endpoint: { hostname: "WIN11-LAB-VM01", os: "Windows", os_release: "11" },
      affected_canary: {
        path: "C:\\Users\\Operator\\Documents\\~CAPT_canary.pdf",
        filename: "~CAPT_canary.pdf",
        directory: "C:\\Users\\Operator\\Documents",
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
        cmdline: ["powershell.exe", "-File", "sweep_docs.ps1"],
        username: "Operator",
        attribution_status: "suspected",
        attribution_method: "recent_process_heuristic",
      },
      response_action: {
        attempted: true,
        success: true,
        method: "terminated",
        detail: "Process terminated gracefully within 5.0s",
        action_timestamp_utc: makeIso(-104 * 60 * 1000),
      },
      signals: [
        { name: "file_deleted", triggered: true, weight: 50, detail: "Canary file was deleted" },
      ],
      webhook_metadata: {
        received_at_utc: makeIso(-104 * 60 * 1000),
        integrity_verified: true,
        firebase_synced: false,
        firebase_mode: "disabled",
      },
    },
  ];

  return {
    incidents: records,
    summary: {
      total_incidents: 3,
      contained_count: 3,
      within_6h_sla_count: 3,
      integrity_verified_count: 3,
      by_severity: { CRITICAL: 2, HIGH: 1 },
      generated_at_utc: makeIso(0),
    },
  };
}
