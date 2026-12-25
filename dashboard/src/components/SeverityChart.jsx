import React from "react";

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"];

const BAR_COLORS = {
  CRITICAL: "bg-rose-500",
  HIGH: "bg-orange-500",
  MEDIUM: "bg-amber-400",
  LOW: "bg-sky-400",
  NONE: "bg-emerald-500",
};

export default function SeverityChart({ summary, incidents }) {
  const bySeverity = summary?.by_severity || {};
  const total = summary?.total_incidents || 0;

  // Compute canary extension breakdown from loaded incidents
  const extCounts = incidents.reduce((acc, item) => {
    const ext = item?.affected_canary?.extension || "other";
    acc[ext] = (acc[ext] || 0) + 1;
    return acc;
  }, {});

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      {/* Severity Distribution */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">
            Threat Severity Distribution
          </h2>
          <span className="text-xs text-slate-400">Weighted Classifier (Task 8)</span>
        </div>

        <div className="mt-4 space-y-3">
          {SEVERITY_ORDER.map((sev) => {
            const count = bySeverity[sev] || 0;
            const pct = total > 0 ? Math.round((count / total) * 100) : 0;
            return (
              <div key={sev} className="space-y-1">
                <div className="flex justify-between text-xs">
                  <span className="font-medium text-slate-300">{sev}</span>
                  <span className="text-slate-400">
                    {count} ({pct}%)
                  </span>
                </div>
                <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${BAR_COLORS[sev]}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Targeted Canary File Types */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Targeted Canary Types</h2>
          <span className="text-xs text-slate-400">Decoy Telemetry</span>
        </div>

        {Object.keys(extCounts).length === 0 ? (
          <p className="mt-8 text-center text-xs text-slate-500">
            No canary events recorded yet.
          </p>
        ) : (
          <div className="mt-4 space-y-3">
            {Object.entries(extCounts).map(([ext, count]) => (
              <div
                key={ext}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5"
              >
                <span className="font-mono text-xs font-semibold text-sky-300">{ext}</span>
                <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-medium text-slate-200">
                  {count} {count === 1 ? "alert" : "alerts"}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
