import React from "react";
import { Download } from "lucide-react";
import {
  downloadIncidentJson,
  formatSlaRemaining,
  formatUtcTime,
} from "../api.js";

export default function AuditLogView({ incidents, selectedReportId, onSelectIncident }) {
  return (
    <div className="rounded-md border border-[#1E2430] bg-[#11141A]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2430] px-4 py-2.5">
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Act 854 Regulatory Audit Log
          </h2>
          <p className="font-mono text-[11px] text-zinc-500">
            Malaysian Cyber Security Act 2024 · 6-Hour Reporting Telemetry &amp; Tamper-Evident SHA-256 Digests
          </p>
        </div>
        <span className="rounded border border-[#1E2430] bg-[#0B0D10] px-2 py-0.5 font-mono text-[11px] tabular-nums text-zinc-400">
          {incidents.length} RECORDS
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-[#1E2430] bg-[#0B0D10] font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <tr>
              <th className="px-3 py-2">Report ID</th>
              <th className="px-3 py-2">Detected (UTC)</th>
              <th className="px-3 py-2">6h Deadline (UTC)</th>
              <th className="px-3 py-2">SLA Remaining</th>
              <th className="px-3 py-2">Forensic SHA-256</th>
              <th className="px-3 py-2">Integrity</th>
              <th className="px-3 py-2 text-right">Export</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1E2430]">
            {incidents.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center font-mono text-xs text-zinc-500">
                  No Act 854 compliance logs available.
                </td>
              </tr>
            ) : (
              incidents.map((item) => {
                const comp = item.compliance || {};
                const meta = item.webhook_metadata || {};
                const sla = formatSlaRemaining(comp.report_deadline_utc);
                const selected = item.report_id === selectedReportId;

                return (
                  <tr
                    key={item.report_id}
                    onClick={() => onSelectIncident(item)}
                    className={`cursor-pointer transition-colors ${
                      selected ? "bg-[#1A202C]" : "hover:bg-[#151921]"
                    }`}
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-zinc-200">
                      {item.report_id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums text-zinc-400">
                      {formatUtcTime(comp.detected_at_utc)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums text-zinc-400">
                      {formatUtcTime(comp.report_deadline_utc)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums">
                      <span className={sla.urgent ? "text-red-400" : "text-amber-400"}>
                        {sla.label}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-zinc-400">
                      {item.forensic_sha256 ? `${item.forensic_sha256.slice(0, 16)}…` : "—"}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px]">
                      <span className={meta.integrity_verified ? "text-emerald-400" : "text-red-400"}>
                        {meta.integrity_verified ? "VERIFIED" : "UNVERIFIED"}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          downloadIncidentJson(item);
                        }}
                        className="inline-flex items-center gap-1 rounded border border-[#1E2430] bg-[#0B0D10] px-2 py-0.5 font-mono text-[10px] text-zinc-300 hover:border-zinc-600"
                      >
                        <Download className="h-3 w-3" strokeWidth={1.5} />
                        JSON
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
