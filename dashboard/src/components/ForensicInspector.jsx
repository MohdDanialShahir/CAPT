import React from "react";
import { X, Download } from "lucide-react";
import {
  downloadIncidentJson,
  formatSlaRemaining,
  formatUtcTime,
} from "../api.js";
import { EntropyGauge } from "./AnalyticsStrip.jsx";

export default function ForensicInspector({ report, onClose }) {
  if (!report) {
    return (
      <aside className="hidden w-96 shrink-0 flex-col items-center justify-center border-l border-[#1E2430] bg-[#11141A] p-6 text-center xl:flex">
        <p className="font-mono text-xs text-zinc-500">NO INCIDENT SELECTED</p>
        <p className="mt-1 text-xs text-zinc-600">
          Select any incident row to inspect forensic SHA-256 hashes, PID attribution, and Act 854 telemetry.
        </p>
      </aside>
    );
  }

  const inc = report.incident || {};
  const comp = report.compliance || {};
  const canary = report.affected_canary || {};
  const proc = report.process_attribution || {};
  const resp = report.response_action || {};
  const endpoint = report.endpoint || {};
  const meta = report.webhook_metadata || {};
  const signals = report.signals || [];
  const sla = formatSlaRemaining(comp.report_deadline_utc);
  const sev = String(inc.severity || "NONE").toUpperCase();

  return (
    <aside className="flex w-full shrink-0 flex-col border-t border-[#1E2430] bg-[#11141A] xl:w-[420px] xl:border-l xl:border-t-0">
      {/* Drawer Header */}
      <div className="flex items-center justify-between border-b border-[#1E2430] px-4 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                sev === "CRITICAL"
                  ? "border-red-500/40 bg-red-500/10 text-red-400"
                  : sev === "HIGH"
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  : "border-zinc-600 bg-zinc-800 text-zinc-300"
              }`}
            >
              {sev} · {inc.threat_score ?? 0}
            </span>
            <span className="truncate font-mono text-[11px] text-zinc-300">
              {inc.incident_id}
            </span>
          </div>
          <p className="mt-0.5 truncate font-mono text-[10px] text-zinc-500">
            {report.report_id}
          </p>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => downloadIncidentJson(report)}
            className="inline-flex items-center gap-1 rounded border border-[#1E2430] bg-[#0B0D10] px-2 py-1 font-mono text-[10px] text-zinc-300 hover:border-zinc-600"
            title="Export Act 854 JSON report"
          >
            <Download className="h-3 w-3" strokeWidth={1.5} />
            JSON
          </button>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-[#1E2430] bg-[#0B0D10] p-1 text-zinc-400 hover:text-zinc-200"
            title="Close inspector"
          >
            <X className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </div>
      </div>

      {/* Scrollable Inspector Body */}
      <div className="flex-1 divide-y divide-[#1E2430] overflow-y-auto text-xs">
        {/* Section 1: Summary & Containment */}
        <section className="p-4 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
            Incident Assessment
          </div>
          <p className="text-zinc-200">{inc.summary || "—"}</p>
          <div className="grid grid-cols-2 gap-2 pt-1 font-mono text-[11px]">
            <div className="rounded border border-[#1E2430] bg-[#0B0D10] p-2">
              <div className="text-[10px] text-zinc-500">CONTAINMENT</div>
              <div className={resp.success ? "text-emerald-400" : "text-red-400"}>
                {String(inc.containment_status || "detected_only").toUpperCase()}
              </div>
            </div>
            <div className="rounded border border-[#1E2430] bg-[#0B0D10] p-2">
              <div className="text-[10px] text-zinc-500">RESPONSE METHOD</div>
              <div className="text-zinc-200">{String(resp.method || "none").toUpperCase()}</div>
            </div>
          </div>
        </section>

        {/* Section 2: Entropy Gauge */}
        <section className="p-4">
          <EntropyGauge entropy={canary.measured_entropy} compact />
        </section>

        {/* Section 3: Process Attribution */}
        <section className="p-4 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
            Process Attribution (Task 7)
          </div>
          <dl className="space-y-1.5 font-mono text-[11px]">
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">ENDPOINT</dt>
              <dd className="text-zinc-200">
                {endpoint.hostname} ({endpoint.os} {endpoint.os_release})
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">PID / NAME</dt>
              <dd className="tabular-nums text-zinc-200">
                {proc.pid ?? "N/A"} / {proc.name || "unknown"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">METHOD</dt>
              <dd className="text-zinc-300">{proc.attribution_method || "none"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">USER</dt>
              <dd className="text-zinc-300">{proc.username || "—"}</dd>
            </div>
            <div className="pt-1">
              <dt className="text-[10px] text-zinc-500">COMMAND LINE</dt>
              <dd className="mt-1 break-all rounded border border-[#1E2430] bg-[#0B0D10] p-2 text-[11px] text-zinc-300">
                {Array.isArray(proc.cmdline) ? proc.cmdline.join(" ") : proc.cmdline || "—"}
              </dd>
            </div>
          </dl>
        </section>

        {/* Section 4: Canary File Forensics */}
        <section className="p-4 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
            Canary File Forensics
          </div>
          <dl className="space-y-1.5 font-mono text-[11px]">
            <div>
              <dt className="text-[10px] text-zinc-500">PATH</dt>
              <dd className="break-all text-zinc-200">{canary.path || "—"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">SIZE DELTA</dt>
              <dd className="tabular-nums text-zinc-200">
                {canary.expected_size_bytes ?? 0} → {canary.actual_size_bytes ?? 0} B
              </dd>
            </div>
            <div>
              <dt className="text-[10px] text-zinc-500">EXPECTED SHA-256</dt>
              <dd className="break-all text-[10px] text-zinc-400">
                {canary.expected_sha256 || "—"}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] text-zinc-500">ACTUAL SHA-256</dt>
              <dd className="break-all text-[10px] text-red-400">
                {canary.actual_sha256 || "—"}
              </dd>
            </div>
          </dl>
        </section>

        {/* Section 5: Act 854 Compliance */}
        <section className="p-4 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
            Act 854 Compliance Telemetry
          </div>
          <dl className="space-y-1.5 font-mono text-[11px]">
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">DETECTED</dt>
              <dd className="tabular-nums text-zinc-200">{formatUtcTime(comp.detected_at_utc)}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">6H DEADLINE</dt>
              <dd className="tabular-nums text-zinc-200">{formatUtcTime(comp.report_deadline_utc)}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">SLA REMAINING</dt>
              <dd className={`tabular-nums ${sla.urgent ? "text-red-400" : "text-amber-400"}`}>
                {sla.label}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">FIREBASE SYNC</dt>
              <dd className={meta.firebase_synced ? "text-emerald-400" : "text-zinc-500"}>
                {meta.firebase_synced ? "SYNCED" : "LOCAL"}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] text-zinc-500">FORENSIC AUDIT DIGEST (SHA-256)</dt>
              <dd className="mt-1 break-all rounded border border-[#1E2430] bg-[#0B0D10] p-2 text-[10px] text-emerald-400">
                {report.forensic_sha256}
              </dd>
            </div>
          </dl>
        </section>

        {/* Section 6: Weighted Signals */}
        <section className="p-4 space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
            Classifier Signals (Task 8)
          </div>
          {signals.length === 0 ? (
            <p className="font-mono text-[11px] text-zinc-600">No signal entries recorded.</p>
          ) : (
            <div className="space-y-1">
              {signals.map((sig) => (
                <div
                  key={sig.name}
                  className="flex items-center justify-between rounded border border-[#1E2430] bg-[#0B0D10] px-2.5 py-1.5 font-mono text-[11px]"
                >
                  <span className="truncate text-zinc-300">{sig.name}</span>
                  <span
                    className={`tabular-nums ${
                      sig.triggered ? "text-red-400" : "text-zinc-600"
                    }`}
                  >
                    {sig.triggered ? `+${sig.weight}` : "0"}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </aside>
  );
}
