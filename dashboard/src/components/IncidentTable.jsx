import React from "react";
import { Search, Cloud, CloudOff, Eye } from "lucide-react";
import { formatUtcTime, formatSlaRemaining } from "../api.js";

const SEVERITY_BADGES = {
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  LOW: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  NONE: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

const CONTAINMENT_BADGES = {
  contained: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  simulated_containment: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  blocked_by_safeguard: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  containment_failed: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  detected_only: "bg-slate-700/50 text-slate-300 border-slate-600",
};

export default function IncidentTable({
  incidents,
  severityFilter,
  onSeverityFilterChange,
  searchQuery,
  onSearchQueryChange,
  onSelectIncident,
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70">
      {/* Table Header & Filters */}
      <div className="flex flex-col gap-3 border-b border-slate-800 p-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Live Incident &amp; Act 854 Audit Feed
          </h2>
          <p className="text-xs text-slate-400">
            Click any row to inspect forensic hashes, PID attribution, and signal breakdown
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchQueryChange(e.target.value)}
              placeholder="Search process, file, ID..."
              className="rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-200 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => onSeverityFilterChange(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Report ID</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Canary File</th>
              <th className="px-4 py-3">Offending Process</th>
              <th className="px-4 py-3">Containment</th>
              <th className="px-4 py-3">Act 854 6h SLA</th>
              <th className="px-4 py-3">Firebase</th>
              <th className="px-4 py-3">Detected</th>
              <th className="px-4 py-3 text-right">Inspect</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {incidents.length === 0 ? (
              <tr>
                <td colSpan={9} className="px-4 py-12 text-center text-slate-500">
                  No incidents match the current filters. Start the Watchdog or load Demo Data to preview.
                </td>
              </tr>
            ) : (
              incidents.map((item) => {
                const inc = item.incident || {};
                const canary = item.affected_canary || {};
                const proc = item.process_attribution || {};
                const comp = item.compliance || {};
                const meta = item.webhook_metadata || {};

                const sev = String(inc.severity || "NONE").toUpperCase();
                const sevClass = SEVERITY_BADGES[sev] || SEVERITY_BADGES.NONE;
                const contStatus = inc.containment_status || "detected_only";
                const contClass = CONTAINMENT_BADGES[contStatus] || CONTAINMENT_BADGES.detected_only;
                const sla = formatSlaRemaining(comp.report_deadline_utc);

                return (
                  <tr
                    key={item.report_id}
                    onClick={() => onSelectIncident(item)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/40"
                  >
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-sky-300">
                      {item.report_id}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${sevClass}`}>
                        {sev} · {inc.threat_score ?? 0}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-200">{canary.filename || "—"}</div>
                      <div className="text-[11px] text-slate-500">
                        {inc.event_type} · entropy {Number(canary.measured_entropy || 0).toFixed(2)}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-mono text-slate-200">
                        {proc.name ? `${proc.name} (PID ${proc.pid})` : "Unattributed"}
                      </div>
                      <div className="text-[11px] text-slate-500">{proc.attribution_method}</div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${contClass}`}>
                        {contStatus.replaceAll("_", " ")}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span
                        className={`font-mono text-[11px] ${
                          sla.expired ? "text-rose-400" : "text-amber-300"
                        }`}
                      >
                        {sla.label}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      {meta.firebase_synced ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <Cloud className="h-3.5 w-3.5" /> Synced
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-slate-500">
                          <CloudOff className="h-3.5 w-3.5" /> Local
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-slate-400">
                      {formatUtcTime(comp.detected_at_utc)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectIncident(item);
                        }}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
                      >
                        <Eye className="h-3 w-3" /> View
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
