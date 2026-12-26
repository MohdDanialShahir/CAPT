import React from "react";
import { ENTROPY_THRESHOLD } from "../api.js";

const CANARY_EXTENSIONS = [".docx", ".pdf", ".xlsx"];

export default function CanaryTelemetryView({ incidents, selectedReportId, onSelectIncident }) {
  const byExt = CANARY_EXTENSIONS.reduce((acc, ext) => {
    const matches = incidents.filter((i) => i?.affected_canary?.extension === ext);
    const maxEnt = matches.reduce(
      (m, i) => Math.max(m, Number(i?.affected_canary?.measured_entropy || 0)),
      0
    );
    acc[ext] = { count: matches.length, maxEntropy: maxEnt };
    return acc;
  }, {});

  return (
    <div className="space-y-3">
      {/* Decoy Type Matrix */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        {CANARY_EXTENSIONS.map((ext) => {
          const stat = byExt[ext];
          const high = stat.maxEntropy >= ENTROPY_THRESHOLD;
          return (
            <div
              key={ext}
              className="rounded-md border border-[#1E2430] bg-[#11141A] p-4"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-zinc-100">
                  ~CAPT_canary{ext}
                </span>
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                    stat.count > 0
                      ? "border-red-500/40 bg-red-500/10 text-red-400"
                      : "border-[#1E2430] bg-[#0B0D10] text-zinc-500"
                  }`}
                >
                  {stat.count} EVENTS
                </span>
              </div>
              <div className="mt-3 flex items-baseline justify-between font-mono text-xs">
                <span className="text-zinc-500">Peak Entropy</span>
                <span className={`tabular-nums ${high ? "text-red-400" : "text-zinc-300"}`}>
                  {stat.maxEntropy.toFixed(4)} / 8.0000
                </span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Canary File Event Table */}
      <div className="rounded-md border border-[#1E2430] bg-[#11141A]">
        <div className="border-b border-[#1E2430] px-4 py-2.5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Monitored Canary File Telemetry
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1E2430] bg-[#0B0D10] font-mono text-[10px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-3 py-2">Canary Path</th>
                <th className="px-3 py-2">Event</th>
                <th className="px-3 py-2">Size Delta</th>
                <th className="px-3 py-2">Entropy (Threshold 7.5)</th>
                <th className="px-3 py-2">Hash Prefix (Actual)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2430]">
              {incidents.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center font-mono text-xs text-zinc-500">
                    No canary telemetry events recorded.
                  </td>
                </tr>
              ) : (
                incidents.map((item) => {
                  const c = item.affected_canary || {};
                  const inc = item.incident || {};
                  const ent = Number(c.measured_entropy || 0);
                  const exp = c.expected_size_bytes ?? 0;
                  const act = c.actual_size_bytes ?? 0;
                  const delta = act - exp;
                  const selected = item.report_id === selectedReportId;

                  return (
                    <tr
                      key={item.report_id}
                      onClick={() => onSelectIncident(item)}
                      className={`cursor-pointer transition-colors ${
                        selected ? "bg-[#1A202C]" : "hover:bg-[#151921]"
                      }`}
                    >
                      <td className="px-3 py-2 font-mono text-[11px] text-zinc-200">
                        {c.path || "—"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-zinc-400">
                        {String(inc.event_type || "—").toUpperCase()}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums text-zinc-300">
                        {exp} → {act} B ({delta >= 0 ? `+${delta}` : delta})
                      </td>
                      <td
                        className={`whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums ${
                          ent >= ENTROPY_THRESHOLD ? "text-red-400" : "text-zinc-300"
                        }`}
                      >
                        {ent.toFixed(4)} b/B
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-zinc-400">
                        {c.actual_sha256 ? c.actual_sha256.slice(0, 16) : "—"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
