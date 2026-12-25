import React from "react";
import { X, ShieldAlert, Cpu, FileWarning, Scale } from "lucide-react";
import { formatUtcTime, formatSlaRemaining } from "../api.js";

export default function IncidentModal({ report, onClose }) {
  if (!report) return null;

  const inc = report.incident || {};
  const comp = report.compliance || {};
  const canary = report.affected_canary || {};
  const proc = report.process_attribution || {};
  const resp = report.response_action || {};
  const endpoint = report.endpoint || {};
  const signals = report.signals || [];
  const sla = formatSlaRemaining(comp.report_deadline_utc);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between border-b border-slate-800 pb-4">
          <div>
            <span className="font-mono text-xs text-sky-400">{report.report_id}</span>
            <h3 className="mt-1 text-lg font-bold text-slate-100">
              {inc.severity} Incident — {canary.filename || "Canary File"}
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">{inc.summary}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Grid Details */}
        <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-2">
          {/* Act 854 Compliance */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
              <Scale className="h-4 w-4" /> Act 854 Compliance Telemetry
            </div>
            <dl className="mt-3 space-y-1.5 text-xs">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">Framework:</dt>
                <dd className="text-right text-slate-200">{comp.framework}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">Detected:</dt>
                <dd className="text-slate-200">{formatUtcTime(comp.detected_at_utc)}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">6h Deadline:</dt>
                <dd className="text-slate-200">{formatUtcTime(comp.report_deadline_utc)}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">SLA Remaining:</dt>
                <dd className="font-mono text-amber-300">{sla.label}</dd>
              </div>
              <div className="pt-1">
                <dt className="text-slate-400">Forensic SHA-256 Digest:</dt>
                <dd className="mt-0.5 break-all font-mono text-[11px] text-emerald-400">
                  {report.forensic_sha256}
                </dd>
              </div>
            </dl>
          </div>

          {/* Process & Containment */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-rose-300">
              <Cpu className="h-4 w-4" /> Process Attribution &amp; Termination
            </div>
            <dl className="mt-3 space-y-1.5 text-xs">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">Endpoint:</dt>
                <dd className="text-slate-200">
                  {endpoint.hostname} ({endpoint.os} {endpoint.os_release})
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">Process / PID:</dt>
                <dd className="font-mono text-slate-200">
                  {proc.name || "Unknown"} ({proc.pid ?? "N/A"})
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">Attribution:</dt>
                <dd className="text-slate-200">
                  {proc.attribution_status} ({proc.attribution_method})
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-400">Action:</dt>
                <dd className="font-semibold text-emerald-300">
                  {resp.method} — {resp.success ? "Success" : "Not terminated"}
                </dd>
              </div>
              <div className="pt-1">
                <dt className="text-slate-400">Command Line:</dt>
                <dd className="mt-0.5 break-all font-mono text-[11px] text-slate-300">
                  {Array.isArray(proc.cmdline) ? proc.cmdline.join(" ") : proc.cmdline || "—"}
                </dd>
              </div>
            </dl>
          </div>
        </div>

        {/* Canary File Forensics */}
        <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-sky-300">
            <FileWarning className="h-4 w-4" /> Canary File Forensics
          </div>
          <div className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
            <div>
              <span className="text-slate-400">Path:</span>
              <p className="break-all font-mono text-[11px] text-slate-200">{canary.path}</p>
            </div>
            <div>
              <span className="text-slate-400">Entropy &amp; Size Delta:</span>
              <p className="font-mono text-slate-200">
                {Number(canary.measured_entropy || 0).toFixed(4)} / 8.0 bits/byte ·{" "}
                {canary.expected_size_bytes ?? 0} → {canary.actual_size_bytes ?? 0} bytes
              </p>
            </div>
            <div>
              <span className="text-slate-400">Expected SHA-256:</span>
              <p className="break-all font-mono text-[11px] text-slate-400">
                {canary.expected_sha256 || "—"}
              </p>
            </div>
            <div>
              <span className="text-slate-400">Actual SHA-256:</span>
              <p className="break-all font-mono text-[11px] text-rose-300">
                {canary.actual_sha256 || "—"}
              </p>
            </div>
          </div>
        </div>

        {/* Signals */}
        <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
            <ShieldAlert className="h-4 w-4 text-rose-400" /> Threat Classification Signals (Score:{" "}
            {inc.threat_score ?? 0})
          </div>
          <div className="mt-3 space-y-2">
            {signals.length === 0 ? (
              <p className="text-xs text-slate-500">No individual signal entries recorded.</p>
            ) : (
              signals.map((sig) => (
                <div
                  key={sig.name}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-mono font-medium text-slate-200">{sig.name}</span>
                    <span className="ml-2 text-slate-400">{sig.detail}</span>
                  </div>
                  <span
                    className={`font-mono font-semibold ${
                      sig.triggered ? "text-rose-400" : "text-slate-500"
                    }`}
                  >
                    {sig.triggered ? `+${sig.weight}` : "0"}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
