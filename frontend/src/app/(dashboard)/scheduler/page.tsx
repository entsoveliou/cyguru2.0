"use client";

import { useEffect, useState } from "react";
import { Clock, RefreshCw, CheckCircle, AlertCircle, Play, Loader2 } from "lucide-react";
import { api } from "@/lib/api";

const C = {
  card: "#131D2D", secondary: "#182438", border: "#243247",
  critical: "#EF4444", high: "#F97316", healthy: "#22C55E", accent: "#3B82F6",
  txPrimary: "#E5E7EB", txSecondary: "#94A3B8", txMuted: "#64748B",
};

interface Job {
  id: string;
  name: string;
  interval_seconds: number | null;
  next_run: string | null;
  status: "active" | "paused";
}

function fmtInterval(secs: number | null): string {
  if (!secs) return "—";
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return s ? `${m}m ${s}s` : `${m}m`;
  }
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  return m ? `${h}h ${m}m` : `${h}h`;
}

function fmtNextRun(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) +
    " " + d.toLocaleDateString([], { month: "short", day: "numeric" });
}

function JobRow({
  job,
  onSave,
}: {
  job: Job;
  onSave: (id: string, secs: number) => Promise<void>;
}) {
  const [editing, setEditing] = useState(false);
  const [inputVal, setInputVal] = useState(String(job.interval_seconds ?? ""));
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);

  async function handleSave() {
    const v = parseInt(inputVal, 10);
    if (isNaN(v) || v < 10) return;
    setSaving(true);
    try {
      await onSave(job.id, v);
      setEditing(false);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } finally {
      setSaving(false);
    }
  }

  return (
    <tr style={{ borderBottom: `1px solid ${C.border}` }}>
      {/* Name + ID */}
      <td style={{ padding: "14px 16px" }}>
        <div style={{ color: C.txPrimary, fontWeight: 600, fontSize: "13px" }}>{job.name}</div>
        <div style={{ color: C.txMuted, fontSize: "11px", marginTop: "2px", fontFamily: "monospace" }}>{job.id}</div>
      </td>

      {/* Status */}
      <td style={{ padding: "14px 16px" }}>
        <span style={{
          display: "inline-flex", alignItems: "center", gap: "5px",
          padding: "3px 9px", borderRadius: "6px", fontSize: "11px", fontWeight: 600,
          background: job.status === "active" ? `${C.healthy}18` : `${C.txMuted}18`,
          color: job.status === "active" ? C.healthy : C.txMuted,
          border: `1px solid ${job.status === "active" ? C.healthy + "40" : C.txMuted + "40"}`,
        }}>
          <span style={{ width: "6px", height: "6px", borderRadius: "50%", background: "currentColor" }} />
          {job.status === "active" ? "Active" : "Paused"}
        </span>
      </td>

      {/* Interval */}
      <td style={{ padding: "14px 16px" }}>
        {editing ? (
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <input
              autoFocus
              value={inputVal}
              onChange={e => setInputVal(e.target.value)}
              onKeyDown={e => { if (e.key === "Enter") handleSave(); if (e.key === "Escape") setEditing(false); }}
              style={{
                width: "80px", padding: "5px 8px", borderRadius: "6px",
                background: C.secondary, border: `1px solid ${C.accent}`,
                color: C.txPrimary, fontSize: "12px", outline: "none",
                fontFamily: "monospace",
              }}
            />
            <span style={{ color: C.txMuted, fontSize: "11px" }}>sec</span>
            <button
              onClick={handleSave}
              disabled={saving}
              style={{
                padding: "4px 10px", borderRadius: "5px", border: "none",
                background: C.accent, color: "#fff", fontSize: "11px", cursor: "pointer",
                display: "flex", alignItems: "center", gap: "4px",
              }}>
              {saving ? <Loader2 size={11} style={{ animation: "spin 1s linear infinite" }} /> : <CheckCircle size={11} />}
              Save
            </button>
            <button
              onClick={() => setEditing(false)}
              style={{ padding: "4px 8px", borderRadius: "5px", border: `1px solid ${C.border}`, background: "none", color: C.txMuted, fontSize: "11px", cursor: "pointer" }}>
              Cancel
            </button>
          </div>
        ) : (
          <div
            onClick={() => { setInputVal(String(job.interval_seconds ?? "")); setEditing(true); }}
            style={{
              display: "inline-flex", alignItems: "center", gap: "7px",
              cursor: "pointer", padding: "4px 10px", borderRadius: "6px",
              background: C.secondary, border: `1px solid ${C.border}`,
              color: C.txPrimary, fontSize: "12px", fontFamily: "monospace",
              transition: "border-color 0.1s",
            }}
            title="Click to edit interval"
            onMouseEnter={e => { (e.currentTarget as HTMLDivElement).style.borderColor = C.accent; }}
            onMouseLeave={e => { (e.currentTarget as HTMLDivElement).style.borderColor = C.border; }}
          >
            <Clock size={12} style={{ color: C.accent }} />
            {fmtInterval(job.interval_seconds)}
            {saved && <CheckCircle size={11} style={{ color: C.healthy }} />}
          </div>
        )}
      </td>

      {/* Next Run */}
      <td style={{ padding: "14px 16px", color: C.txSecondary, fontSize: "12px", fontFamily: "monospace" }}>
        {fmtNextRun(job.next_run)}
      </td>
    </tr>
  );
}

export default function SchedulerPage() {
  const [jobs, setJobs] = useState<Job[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  async function load() {
    setRefreshing(true);
    setError(null);
    try {
      const data = await api.get<{ jobs: Job[] }>("/scheduler/jobs");
      setJobs(data.jobs);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load scheduler jobs");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    load();
    const id = setInterval(load, 10000);  // auto-refresh every 10s
    return () => clearInterval(id);
  }, []);

  async function handleSave(jobId: string, intervalSeconds: number) {
    await api.patch(`/scheduler/jobs/${jobId}`, { interval_seconds: intervalSeconds });
    await load();
  }

  return (
    <div style={{ padding: "24px", maxWidth: "900px" }}>
      {/* Header */}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "24px" }}>
        <div>
          <h1 style={{ color: C.txPrimary, fontSize: "20px", fontWeight: 700, display: "flex", alignItems: "center", gap: "10px" }}>
            <Play size={20} style={{ color: C.accent }} />
            Scheduler
          </h1>
          <p style={{ color: C.txMuted, fontSize: "13px", marginTop: "4px" }}>
            Manage automated jobs — click any interval to edit it. Changes take effect immediately and persist across restarts.
          </p>
        </div>
        <button
          onClick={load}
          disabled={refreshing}
          style={{
            display: "flex", alignItems: "center", gap: "7px", padding: "8px 16px",
            borderRadius: "8px", border: `1px solid ${C.border}`, background: C.secondary,
            color: C.txSecondary, fontSize: "12px", cursor: "pointer",
          }}>
          <RefreshCw size={13} style={{ animation: refreshing ? "spin 0.8s linear infinite" : "none" }} />
          Refresh
        </button>
      </div>

      {error && (
        <div style={{
          display: "flex", alignItems: "center", gap: "8px", padding: "12px 16px",
          background: `${C.critical}10`, border: `1px solid ${C.critical}30`,
          borderRadius: "8px", marginBottom: "16px", color: C.critical, fontSize: "13px",
        }}>
          <AlertCircle size={15} />
          {error}
        </div>
      )}

      {/* Table */}
      <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "10px", overflow: "hidden" }}>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ background: C.secondary, borderBottom: `1px solid ${C.border}` }}>
              {["Job", "Status", "Interval", "Next Run"].map(h => (
                <th key={h} style={{
                  padding: "10px 16px", textAlign: "left",
                  color: C.txMuted, fontSize: "11px", fontWeight: 600,
                  textTransform: "uppercase", letterSpacing: "0.07em",
                }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={4} style={{ padding: "40px", textAlign: "center", color: C.txMuted, fontSize: "13px" }}>
                <Loader2 size={20} style={{ animation: "spin 1s linear infinite", margin: "0 auto 8px", display: "block" }} />
                Loading jobs…
              </td></tr>
            ) : jobs.length === 0 ? (
              <tr><td colSpan={4} style={{ padding: "40px", textAlign: "center", color: C.txMuted, fontSize: "13px" }}>No jobs found</td></tr>
            ) : (
              jobs.map(job => <JobRow key={job.id} job={job} onSave={handleSave} />)
            )}
          </tbody>
        </table>
      </div>

      <style>{`
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}
