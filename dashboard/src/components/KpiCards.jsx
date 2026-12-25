import React from "react";
import { ShieldAlert, ShieldCheck, Clock, FileCheck2 } from "lucide-react";

export default function KpiCards({ summary }) {
  const total = summary?.total_incidents ?? 0;
  const contained = summary?.contained_count ?? 0;
  const withinSla = summary?.within_6h_sla_count ?? 0;
  const integrityOk = summary?.integrity_verified_count ?? 0;

  const containmentPct = total > 0 ? Math.round((contained / total) * 100) : 0;
  const slaPct = total > 0 ? Math.round((withinSla / total) * 100) : 100;

  const cards = [
    {
      label: "Total Incidents",
      value: total,
      sub: "Canary tripwire alerts",
      icon: ShieldAlert,
      accent: "text-rose-400 bg-rose-500/10 border-rose-500/20",
    },
    {
      label: "Auto-Contained",
      value: `${contained} / ${total}`,
      sub: `${containmentPct}% threat termination rate`,
      icon: ShieldCheck,
      accent: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    },
    {
      label: "Act 854 6h SLA",
      value: `${withinSla} / ${total}`,
      sub: `${slaPct}% within reporting window`,
      icon: Clock,
      accent: "text-amber-400 bg-amber-500/10 border-amber-500/20",
    },
    {
      label: "Forensic Integrity",
      value: `${integrityOk} / ${total}`,
      sub: "SHA-256 audit digest verified",
      icon: FileCheck2,
      accent: "text-sky-400 bg-sky-500/10 border-sky-500/20",
    },
  ];

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 shadow-sm"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
                {card.label}
              </span>
              <div className={`rounded-lg border p-2 ${card.accent}`}>
                <Icon className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-3 text-2xl font-bold text-slate-100">{card.value}</div>
            <p className="mt-1 text-xs text-slate-400">{card.sub}</p>
          </div>
        );
      })}
    </div>
  );
}
