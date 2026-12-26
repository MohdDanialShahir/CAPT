import React from "react";
import { ENTROPY_THRESHOLD, formatShortTime } from "../api.js";

const SEVERITY_SEGMENTS = [
  { key: "CRITICAL", label: "CRITICAL", color: "bg-red-500", text: "text-red-400" },
  { key: "HIGH", label: "HIGH", color: "bg-amber-500", text: "text-amber-400" },
  { key: "MEDIUM", label: "MEDIUM", color: "bg-yellow-500", text: "text-yellow-400" },
  { key: "LOW", label: "LOW", color: "bg-zinc-400", text: "text-zinc-300" },
  { key: "NONE", label: "NONE", color: "bg-emerald-500", text: "text-emerald-400" },
];

export function EntropyGauge({ entropy = 0, compact = false }) {
  const value = Math.max(0, Math.min(8, Number(entropy) || 0));
  const valuePct = (value / 8) * 100;
  const thresholdPct = (ENTROPY_THRESHOLD / 8) * 100; // 93.75%
  const exceeded = value >= ENTROPY_THRESHOLD;

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between text-xs">
        <span className="text-zinc-400">Shannon Entropy (0–8 b/B)</span>
        <span
          className={`font-mono font-semibold tabular-nums ${
            exceeded ? "text-red-400" : "text-zinc-200"
          }`}
        >
          {value.toFixed(4)} b/B
        </span>
      </div>

      <div className={`relative w-full overflow-visible rounded-sm bg-[#0B0D10] border border-[#1E2430] ${compact ? "h-2.5" : "h-3.5"}`}>
        <div
          className={`h-full transition-all duration-200 ${
            exceeded ? "bg-red-500" : value >= 6.0 ? "bg-amber-500" : "bg-emerald-500"
          }`}
          style={{ width: `${valuePct}%` }}
        />
        {/* 7.5 bits/byte threshold line */}
        <div
          className="absolute -top-1 -bottom-1 w-px bg-amber-400"
          style={{ left: `${thresholdPct}%` }}
          title={`Encryption threshold: ${ENTROPY_THRESHOLD} bits/byte`}
        />
      </div>

      <div className="flex items-center justify-between font-mono text-[10px] tabular-nums text-zinc-500">
        <span>0.00</span>
        <span className="text-amber-400">THRESHOLD {ENTROPY_THRESHOLD.toFixed(1)} b/B</span>
        <span>8.00</span>
      </div>
    </div>
  );
}

export default function AnalyticsStrip({ summary, incidents, selectedReport }) {
  const bySeverity = summary?.by_severity || {};
  const total = summary?.total_incidents || 0;

  // Latest or selected entropy reading
  const activeIncident = selectedReport || incidents[0] || null;
  const activeEntropy = activeIncident?.affected_canary?.measured_entropy ?? 0;
  const maxEntropy = incidents.reduce(
    (max, item) => Math.max(max, Number(item?.affected_canary?.measured_entropy || 0)),
    0
  );

  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
      {/* Stacked Severity Meter + Activity Strip */}
      <div className="rounded-md border border-[#1E2430] bg-[#11141A] p-4 lg:col-span-7">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Severity Breakdown &amp; Event Timeline
          </h2>
          <span className="font-mono text-[11px] tabular-nums text-zinc-500">
            N = {total}
          </span>
        </div>

        {/* Stacked Severity Meter */}
        <div className="mt-3 flex h-3 w-full overflow-hidden rounded-sm border border-[#1E2430] bg-[#0B0D10]">
          {total === 0 ? (
            <div className="h-full w-full bg-[#161A22]" />
          ) : (
            SEVERITY_SEGMENTS.map((seg) => {
              const count = bySeverity[seg.key] || 0;
              if (count === 0) return null;
              const widthPct = (count / total) * 100;
              return (
                <div
                  key={seg.key}
                  className={`${seg.color} h-full border-r border-[#0B0D10] last:border-r-0`}
                  style={{ width: `${widthPct}%` }}
                  title={`${seg.label}: ${count}`}
                />
              );
            })
          )}
        </div>

        {/* Compact tabular counts */}
        <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 font-mono text-[11px] tabular-nums">
          {SEVERITY_SEGMENTS.map((seg) => {
            const count = bySeverity[seg.key] || 0;
            return (
              <div key={seg.key} className="flex items-center gap-1.5">
                <span className={`inline-block h-2 w-2 rounded-sm ${seg.color}`} />
                <span className="text-zinc-400">{seg.label}</span>
                <span className={count > 0 ? seg.text : "text-zinc-600"}>{count}</span>
              </div>
            );
          })}
        </div>

        {/* Compact Recent Activity Strip */}
        <div className="mt-3 border-t border-[#1E2430] pt-2.5">
          <div className="flex items-center justify-between text-[11px] text-zinc-500">
            <span>RECENT DETECTIONS</span>
            <span className="font-mono">UTC</span>
          </div>
          {incidents.length === 0 ? (
            <p className="mt-1.5 font-mono text-[11px] text-zinc-600">
              No canary events recorded.
            </p>
          ) : (
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {incidents.slice(0, 8).map((item) => {
                const sev = String(item?.incident?.severity || "NONE").toUpperCase();
                const dotColor =
                  sev === "CRITICAL"
                    ? "bg-red-500"
                    : sev === "HIGH"
                    ? "bg-amber-500"
                    : "bg-emerald-500";
                return (
                  <span
                    key={item.report_id}
                    className="inline-flex items-center gap-1.5 rounded border border-[#1E2430] bg-[#0B0D10] px-2 py-0.5 font-mono text-[10px] tabular-nums text-zinc-300"
                  >
                    <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
                    <span>{formatShortTime(item?.compliance?.detected_at_utc)}</span>
                    <span className="text-zinc-500">{item?.affected_canary?.extension || ""}</span>
                  </span>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Entropy Threshold Panel */}
      <div className="rounded-md border border-[#1E2430] bg-[#11141A] p-4 lg:col-span-5">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Entropy Threshold Monitor
          </h2>
          <span className="font-mono text-[11px] tabular-nums text-zinc-500">
            PEAK {maxEntropy.toFixed(2)} b/B
          </span>
        </div>

        <div className="mt-3">
          <EntropyGauge entropy={activeEntropy} />
        </div>

        <div className="mt-3 grid grid-cols-2 gap-2 border-t border-[#1E2430] pt-2.5 font-mono text-[11px]">
          <div>
            <span className="text-zinc-500">ACTIVE TARGET</span>
            <p className="truncate text-zinc-200">
              {activeIncident?.affected_canary?.filename || "—"}
            </p>
          </div>
          <div>
            <span className="text-zinc-500">ACTION</span>
            <p className="text-emerald-400">
              {activeIncident?.response_action?.method?.toUpperCase() || "NONE"}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
