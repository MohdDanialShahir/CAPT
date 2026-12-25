import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Shield, RefreshCw, Cloud, Radio, Sparkles } from "lucide-react";
import {
  buildDemoDataset,
  fetchComplianceSummary,
  fetchHealth,
  fetchIncidents,
  triggerFirebaseSync,
} from "./api.js";
import KpiCards from "./components/KpiCards.jsx";
import SeverityChart from "./components/SeverityChart.jsx";
import IncidentTable from "./components/IncidentTable.jsx";
import IncidentModal from "./components/IncidentModal.jsx";

export default function App() {
  const [incidents, setIncidents] = useState([]);
  const [summary, setSummary] = useState(null);
  const [health, setHealth] = useState(null);
  const [backendOnline, setBackendOnline] = useState(false);
  const [demoMode, setDemoMode] = useState(false);
  const [loading, setLoading] = useState(true);
  const [syncMessage, setSyncMessage] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedReport, setSelectedReport] = useState(null);

  const loadData = useCallback(async () => {
    if (demoMode) {
      const demo = buildDemoDataset();
      setIncidents(demo.incidents);
      setSummary(demo.summary);
      setLoading(false);
      return;
    }

    try {
      const [h, incRes, sumRes] = await Promise.all([
        fetchHealth(),
        fetchIncidents({ limit: 100 }),
        fetchComplianceSummary(),
      ]);
      setHealth(h);
      setIncidents(incRes.incidents || []);
      setSummary(sumRes);
      setBackendOnline(true);
    } catch {
      setBackendOnline(false);
      setHealth(null);
    } finally {
      setLoading(false);
    }
  }, [demoMode]);

  useEffect(() => {
    loadData();
    const timer = setInterval(loadData, 3000);
    return () => clearInterval(timer);
  }, [loadData]);

  const handleToggleDemo = () => {
    setSyncMessage("");
    setDemoMode((prev) => !prev);
  };

  const handleFirebaseSync = async () => {
    try {
      setSyncMessage("Syncing...");
      const res = await triggerFirebaseSync();
      setSyncMessage(`Synced ${res.synced}/${res.pending} pending (${res.mode})`);
      await loadData();
    } catch (err) {
      setSyncMessage(`Sync failed: ${err.message}`);
    }
  };

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((item) => {
      const sev = String(item?.incident?.severity || "").toUpperCase();
      if (severityFilter !== "ALL" && sev !== severityFilter) return false;
      if (!q) return true;
      const haystack = [
        item.report_id,
        item?.incident?.incident_id,
        item?.incident?.summary,
        item?.affected_canary?.filename,
        item?.affected_canary?.path,
        item?.process_attribution?.name,
        String(item?.process_attribution?.pid || ""),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [incidents, severityFilter, searchQuery]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Top Navbar */}
      <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-slate-100">
                CAPT — Ransomware Detection &amp; Act 854 SOC
              </h1>
              <p className="text-xs text-slate-400">
                Canary-Based Automated Process Terminator · Live Telemetry Dashboard
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Connection Pill */}
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                demoMode
                  ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                  : backendOnline
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-300"
              }`}
            >
              <Radio className="h-3 w-3" />
              {demoMode
                ? "Demo Preview Mode"
                : backendOnline
                ? "Flask Backend Connected"
                : "Backend Offline (127.0.0.1:5000)"}
            </span>

            {backendOnline && !demoMode && (
              <button
                type="button"
                onClick={handleFirebaseSync}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                title={
                  health?.firebase_configured
                    ? "Push pending incidents to Firebase RTDB"
                    : "FIREBASE_DB_URL not configured on backend"
                }
              >
                <Cloud className="h-3.5 w-3.5 text-sky-400" />
                Sync Firebase
              </button>
            )}

            <button
              type="button"
              onClick={handleToggleDemo}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              <Sparkles className="h-3.5 w-3.5 text-amber-400" />
              {demoMode ? "Use Live API" : "Load Demo Data"}
            </button>

            <button
              type="button"
              onClick={loadData}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6">
        {!backendOnline && !demoMode && !loading && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
            <strong>Flask webhook not reachable at 127.0.0.1:5000.</strong> Start it with{" "}
            <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-amber-300">
              python webhook_server.py
            </code>{" "}
            or click <strong>Load Demo Data</strong> above to preview the dashboard UI.
          </div>
        )}

        {syncMessage && (
          <div className="rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-200">
            Firebase Sync: {syncMessage}
          </div>
        )}

        <KpiCards summary={summary} />
        <SeverityChart summary={summary} incidents={incidents} />
        <IncidentTable
          incidents={filteredIncidents}
          severityFilter={severityFilter}
          onSeverityFilterChange={setSeverityFilter}
          searchQuery={searchQuery}
          onSearchQueryChange={setSearchQuery}
          onSelectIncident={setSelectedReport}
        />
      </main>

      <IncidentModal report={selectedReport} onClose={() => setSelectedReport(null)} />
    </div>
  );
}
