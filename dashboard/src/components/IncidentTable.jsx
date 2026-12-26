import React from "react";
import { Search } from "lucide-react";
import { formatUtcTime, formatSlaRemaining } from "../api.js";

const SEVERITY_STYLE = {
  CRITICAL: "border-red-500/40 bg-red-500/10 text-red-400",
  HIGH: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  MEDIUM: "border-yellow-500/40 bg-yellow-500/10 text-yellow-300",
  LOW: "border-zinc-600 bg-zinc-800 text-zinc-300",
  NONE: "border-emerald-500/40 bg-emerald-500/10 text-emerald-400",
};

export default function IncidentTable({
  incidents,
  selectedReportId,
  severityFilter,
  onSeverityFilterChange,
  searchQuery,
  onSearchQueryChange,
  onSelectIncident,
}) {
  return (
    <div className="flex flex-col rounded-md border border-[#1E2430] bg-[#11141A]">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2430] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Incident Queue
          </h2>
          <span className="rounded border border-[#1E2430] bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-zinc-400">
            {incidents.length}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500"
              strokeWidth={1.5}
            />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchQueryChange(e.target.value)}
              placeholder="Filter PID, canary, report ID..."
              className="w-52 rounded-md border border-[#1E2430] bg-[#0B0D10] py-1 pl-8 pr-2.5 text-xs text-zinc-200 placeholder-zinc-600 focus:border-zinc-500 focus:outline-none"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => onSeverityFilterChange(e.target.value)}
            className="rounded-md border border-[#1E2430] bg-[#0B0D10] px-2.5 py-1 text-xs text-zinc-200 focus:border-zinc-500 focus:outline-none"
          >
            <option value="ALL">ALL SEVERITIES</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>
      </div>

      {/* Dense Console Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-[#1E2430] bg-[#0B0D10] font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <tr>
              <th className="px-3 py-2">Timestamp (UTC)</th>
              <th className="px-3 py-2">Severity</th>
              <th className="px-3 py-2">Canary Target</th>
              <th className="px-3 py-2">Entropy</th>
              <th className="px-3 py-2">Process / PID</th>
              <th className="px-3 py-2">Containment</th>
              <th className="px-3 py-2">Act 854 SLA</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1E2430]">
            {incidents.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center font-mono text-xs text-zinc-500">
                  No incidents matching filter. Start Watchdog or switch to Sample Feed.
                </td>
              </tr>
            ) : (
              incidents.map((item) => {
                const inc = item.incident || {};
                const canary = item.affected_canary || {};
                const proc = item.process_attribution || {};
                const comp = item.compliance || {};

                const sev = String(inc.severity || "NONE").toUpperCase();
                const sevClass = SEVERITY_STYLE[sev] || SEVERITY_STYLE.NONE;
                const sla = formatSlaRemaining(comp.report_deadline_utc);
                const selected = item.report_id === selectedReportId;
                const contained = inc.containment_status === "contained";
                const entropy = Number(canary.measured_entropy || 0);

                return (
                  <tr
                    key={item.report_id}
                    onClick={() => onSelectIncident(item)}
                    className={`cursor-pointer transition-colors ${
                      selected
                        ? "bg-[#1A202C]"
                        : "hover:bg-[#151921]"
                    }`}
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums text-zinc-400">
                      {formatUtcTime(comp.detected_at_utc)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <span
                        className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${sevClass}`}
                      >
                        {sev} {inc.threat_score ?? 0}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <div className="font-mono text-[11px] text-zinc-200">
                        {canary.filename || "—"}
                      </div>
                      <div className="font-mono text-[10px] text-zinc-500">
                        {inc.event_type?.toUpperCase()}
                      </div>
                    </td>
                    <td
                      className={`whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums ${
                        entropy >= 7.5 ? "text-red-400" : "text-zinc-400"
                      }`}
                    >
                      {entropy.toFixed(4)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums text-zinc-200">
                      {proc.name ? `${proc.name} (${proc.pid})` : "UNATTRIBUTED"}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px]">
                      <span className={contained ? "text-emerald-400" : "text-red-400"}>
                        {String(inc.containment_status || "detected_only").toUpperCase()}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums">
                      <span className={sla.urgent ? "text-red-400" : "text-amber-400"}>
                        {sla.label}
                      </span>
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
