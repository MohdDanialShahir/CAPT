import React from "react";
import { RefreshCw, Cloud } from "lucide-react";

export default function TelemetryStrip({
  health,
  summary,
  backendOnline,
  demoMode,
  onToggleDemo,
  onRefresh,
  onSyncFirebase,
  syncMessage,
}) {
  const total = summary?.total_incidents ?? 0;
  const contained = summary?.contained_count ?? 0;
  const withinSla = summary?.within_6h_sla_count ?? 0;
  const integrityOk = summary?.integrity_verified_count ?? 0;

  const containmentPct = total > 0 ? Math.round((contained / total) * 100) : 100;
  const slaPct = total > 0 ? Math.round((withinSla / total) * 100) : 100;
  const fbConfigured = Boolean(health?.firebase_configured);

  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2430] bg-[#11141A] px-4 py-2">
      {/* Compact Single-Line Telemetry Strip */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
        <div className="flex items-center gap-2">
          <span
            className={`h-2 w-2 rounded-full ${
              demoMode
                ? "bg-amber-400"
                : backendOnline
                ? "bg-emerald-500"
                : "bg-red-500"
            }`}
          />
          <span className="text-zinc-400">Endpoint API:</span>
          <span className="font-mono font-medium text-zinc-100">
            {demoMode ? "SAMPLE FEED" : backendOnline ? "ONLINE" : "DISCONNECTED"}
          </span>
        </div>

        <span className="hidden h-3.5 w-px bg-[#1E2430] sm:inline-block" />

        <div className="flex items-center gap-1.5">
          <span className="text-zinc-400">Incidents:</span>
          <span className="font-mono font-semibold tabular-nums text-zinc-100">{total}</span>
        </div>

        <span className="hidden h-3.5 w-px bg-[#1E2430] sm:inline-block" />

        <div className="flex items-center gap-1.5">
          <span className="text-zinc-400">Containment:</span>
          <span
            className={`font-mono font-semibold tabular-nums ${
              total === 0 || contained === total ? "text-emerald-400" : "text-red-400"
            }`}
          >
            {contained}/{total} ({containmentPct}%)
          </span>
        </div>

        <span className="hidden h-3.5 w-px bg-[#1E2430] sm:inline-block" />

        <div className="flex items-center gap-1.5">
          <span className="text-zinc-400">Act 854 6h SLA:</span>
          <span
            className={`font-mono font-semibold tabular-nums ${
              total === 0 || withinSla === total ? "text-emerald-400" : "text-amber-400"
            }`}
          >
            {withinSla}/{total} ({slaPct}%)
          </span>
        </div>

        <span className="hidden h-3.5 w-px bg-[#1E2430] sm:inline-block" />

        <div className="flex items-center gap-1.5">
          <span className="text-zinc-400">SHA-256 Audit:</span>
          <span
            className={`font-mono font-semibold tabular-nums ${
              integrityOk === total ? "text-emerald-400" : "text-red-400"
            }`}
          >
            {integrityOk}/{total}
          </span>
        </div>

        <span className="hidden h-3.5 w-px bg-[#1E2430] sm:inline-block" />

        <div className="flex items-center gap-1.5">
          <span className="text-zinc-400">Firebase RTDB:</span>
          <span className={`font-mono ${fbConfigured ? "text-emerald-400" : "text-zinc-500"}`}>
            {demoMode ? "SIMULATED" : fbConfigured ? "CONFIGURED" : "LOCAL ONLY"}
          </span>
        </div>
      </div>

      {/* Controls */}
      <div className="flex items-center gap-2">
        {syncMessage && (
          <span className="font-mono text-[11px] text-zinc-400">{syncMessage}</span>
        )}

        {backendOnline && !demoMode && (
          <button
            type="button"
            onClick={onSyncFirebase}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#1E2430] bg-[#0B0D10] px-2.5 py-1 text-xs font-medium text-zinc-200 hover:border-zinc-600 hover:bg-[#161B23]"
          >
            <Cloud className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.5} />
            Sync RTDB
          </button>
        )}

        <button
          type="button"
          onClick={onToggleDemo}
          className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
            demoMode
              ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
              : "border-[#1E2430] bg-[#0B0D10] text-zinc-300 hover:border-zinc-600 hover:bg-[#161B23]"
          }`}
        >
          {demoMode ? "Exit Sample Feed" : "Sample Feed"}
        </button>

        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-md border border-[#1E2430] bg-[#0B0D10] px-2.5 py-1 text-xs font-medium text-zinc-200 hover:border-zinc-600 hover:bg-[#161B23]"
        >
          <RefreshCw className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.5} />
          Refresh
        </button>
      </div>
    </header>
  );
}
