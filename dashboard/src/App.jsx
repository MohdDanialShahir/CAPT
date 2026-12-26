import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  buildDemoDataset,
  fetchComplianceSummary,
  fetchHealth,
  fetchIncidents,
  triggerFirebaseSync,
} from "./api.js";
import Sidebar from "./components/Sidebar.jsx";
import TelemetryStrip from "./components/TelemetryStrip.jsx";
import AnalyticsStrip from "./components/AnalyticsStrip.jsx";
import IncidentTable from "./components/IncidentTable.jsx";
import ForensicInspector from "./components/ForensicInspector.jsx";
import AuditLogView from "./components/AuditLogView.jsx";
import CanaryTelemetryView from "./components/CanaryTelemetryView.jsx";

export default function App() {
  const [activeView, setActiveView] = useState("overview");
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
      setSelectedReport((prev) => prev || demo.incidents[0] || null);
      setLoading(false);
      return;
    }

    try {
      const h = await fetchHealth();
      const [incRes, sumRes] = await Promise.all([
        fetchIncidents({ limit: 100 }),
        fetchComplianceSummary(),
      ]);
      const list = incRes.incidents || [];
      setHealth(h);
      setIncidents(list);
      setSummary(sumRes);
      setBackendOnline(true);
      setSelectedReport((prev) => {
        if (!prev) return list[0] || null;
        return list.find((r) => r.report_id === prev.report_id) || list[0] || null;
      });
    } catch {
      setBackendOnline(false);
      setHealth(null);
    } finally {
      setLoading(false);
    }
  }, [demoMode]);

  useEffect(() => {
    loadData();
    const intervalMs = backendOnline ? 3000 : 10000;
    const timer = setInterval(loadData, intervalMs);
    return () => clearInterval(timer);
  }, [loadData, backendOnline]);

  const handleToggleDemo = () => {
    setSyncMessage("");
    setSelectedReport(null);
    setDemoMode((prev) => !prev);
  };

  const handleFirebaseSync = async () => {
    try {
      setSyncMessage("Syncing...");
      const res = await triggerFirebaseSync();
      setSyncMessage(`Synced ${res.synced}/${res.pending} (${res.mode})`);
      await loadData();
    } catch (err) {
      setSyncMessage(`Sync error: ${err.message}`);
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
    <div className="flex min-h-screen flex-col bg-[#0B0D10] text-zinc-100 lg:flex-row">
      {/* Left Workbench Sidebar */}
      <Sidebar
        activeView={activeView}
        onSelectView={setActiveView}
        incidentCount={incidents.length}
        backendOnline={backendOnline}
        demoMode={demoMode}
      />

      {/* Main Content + Docked Inspector */}
      <div className="flex min-w-0 flex-1 flex-col">
        <TelemetryStrip
          health={health}
          summary={summary}
          backendOnline={backendOnline}
          demoMode={demoMode}
          onToggleDemo={handleToggleDemo}
          onRefresh={loadData}
          onSyncFirebase={handleFirebaseSync}
          syncMessage={syncMessage}
        />

        <div className="flex min-h-0 flex-1 flex-col xl:flex-row">
          {/* Primary Workspace Pane */}
          <main className="min-w-0 flex-1 space-y-3 overflow-y-auto p-4">
            {!backendOnline && !demoMode && !loading && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
                <span>
                  Flask webhook unreachable at <code className="font-mono">127.0.0.1:5000</code>.
                  Run <code className="font-mono">python webhook_server.py</code> or load Sample Feed.
                </span>
                <button
                  type="button"
                  onClick={handleToggleDemo}
                  className="rounded border border-amber-500/40 bg-[#0B0D10] px-2.5 py-0.5 font-mono text-[11px] text-amber-200 hover:bg-[#161A22]"
                >
                  Load Sample Feed
                </button>
              </div>
            )}

            {activeView === "overview" && (
              <>
                <AnalyticsStrip
                  summary={summary}
                  incidents={incidents}
                  selectedReport={selectedReport}
                />
                <IncidentTable
                  incidents={filteredIncidents}
                  selectedReportId={selectedReport?.report_id}
                  severityFilter={severityFilter}
                  onSeverityFilterChange={setSeverityFilter}
                  searchQuery={searchQuery}
                  onSearchQueryChange={setSearchQuery}
                  onSelectIncident={setSelectedReport}
                />
              </>
            )}

            {activeView === "incidents" && (
              <IncidentTable
                incidents={filteredIncidents}
                selectedReportId={selectedReport?.report_id}
                severityFilter={severityFilter}
                onSeverityFilterChange={setSeverityFilter}
                searchQuery={searchQuery}
                onSearchQueryChange={setSearchQuery}
                onSelectIncident={setSelectedReport}
              />
            )}

            {activeView === "audit" && (
              <AuditLogView
                incidents={filteredIncidents}
                selectedReportId={selectedReport?.report_id}
                onSelectIncident={setSelectedReport}
              />
            )}

            {activeView === "canary" && (
              <CanaryTelemetryView
                incidents={filteredIncidents}
                selectedReportId={selectedReport?.report_id}
                onSelectIncident={setSelectedReport}
              />
            )}
          </main>

          {/* Docked Right-Hand Forensic Inspector */}
          <ForensicInspector
            report={selectedReport}
            onClose={() => setSelectedReport(null)}
          />
        </div>
      </div>
    </div>
  );
}
