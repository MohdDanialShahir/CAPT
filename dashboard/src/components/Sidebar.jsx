import React from "react";
import { LayoutGrid, Activity, FileCheck2, HardDrive } from "lucide-react";

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutGrid },
  { id: "incidents", label: "Live Incidents", icon: Activity },
  { id: "audit", label: "Act 854 Audit Log", icon: FileCheck2 },
  { id: "canary", label: "Canary Telemetry", icon: HardDrive },
];

export default function Sidebar({ activeView, onSelectView, incidentCount, backendOnline, demoMode }) {
  return (
    <aside className="flex w-full shrink-0 flex-col border-b border-[#1E2430] bg-[#11141A] lg:w-56 lg:border-b-0 lg:border-r">
      {/* Brand mark */}
      <div className="flex h-12 items-center justify-between border-b border-[#1E2430] px-4">
        <div className="flex items-center gap-2">
          <span className="inline-block h-2 w-2 rounded-sm bg-red-500" />
          <span className="font-mono text-xs font-semibold tracking-wider text-zinc-100">
            CAPT // CONSOLE
          </span>
        </div>
        <span className="rounded border border-[#1E2430] bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
          v1.0
        </span>
      </div>

      {/* Navigation */}
      <nav className="flex flex-row gap-1 overflow-x-auto p-2 lg:flex-col">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectView(item.id)}
              className={`flex shrink-0 items-center justify-between rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors ${
                active
                  ? "bg-[#1A1F29] text-zinc-100 border border-[#283142]"
                  : "text-zinc-400 border border-transparent hover:bg-[#151921] hover:text-zinc-200"
              }`}
            >
              <span className="flex items-center gap-2">
                <Icon className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>{item.label}</span>
              </span>
              {item.id === "incidents" && (
                <span className="ml-2 rounded bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-zinc-400">
                  {incidentCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom runtime indicator */}
      <div className="mt-auto hidden border-t border-[#1E2430] p-3 lg:block">
        <div className="space-y-1.5 font-mono text-[11px] text-zinc-500">
          <div className="flex items-center justify-between">
            <span>SOURCE</span>
            <span className={demoMode ? "text-amber-400" : backendOnline ? "text-emerald-400" : "text-red-400"}>
              {demoMode ? "SAMPLE" : backendOnline ? "127.0.0.1:5000" : "OFFLINE"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>STANDARD</span>
            <span className="text-zinc-300">ACT 854</span>
          </div>
          <div className="flex items-center justify-between">
            <span>SLA WINDOW</span>
            <span className="tabular-nums text-zinc-300">06:00:00</span>
          </div>
        </div>
      </div>
    </aside>
  );
}
