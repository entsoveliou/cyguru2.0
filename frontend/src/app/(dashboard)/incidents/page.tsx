"use client";

import { useEffect, useState, useCallback } from "react";
import {
  ShieldAlert, RefreshCw, ChevronLeft, ChevronRight,
  X, ChevronDown, ChevronUp, Zap, BrainCircuit, AlertTriangle,
} from "lucide-react";
import { api } from "@/lib/api";

const C = {
  card: "#131D2D", secondary: "#182438", border: "#243247",
  critical: "#EF4444", high: "#F97316", medium: "#F59E0B",
  low: "#3B82F6", healthy: "#22C55E", accent: "#3B82F6",
  txPrimary: "#E5E7EB", txSecondary: "#94A3B8", txMuted: "#64748B",
};

const PAGE_SIZE = 50;
const VALID_STATUSES = ["open", "investigating", "resolved", "false_positive"];

// lookback options: value=null means "all time"
const LOOKBACK_OPTS = [
  { label: "1h",    value: 1 },
  { label: "6h",    value: 6 },
  { label: "24h",   value: 24 },
  { label: "7d",    value: 168 },
  { label: "30d",   value: 720 },
  { label: "All",   value: null },
];

interface Incident {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium";
  status: string;
  rule_id: string;
  rule_description: string | null;
  category: string | null;
  agent_id: string | null;
  agent_name: string | null;
  alert_id: string | null;
  alert_timestamp: string | null;
  alert_data: Record<string, unknown> | null;
  mitre_ids: string[];
  analysis_steps: string[];
  analysis_verdict: string | null;
  analysis_confidence: number | null;
  analysis_reasoning: string | null;
  analysis_method: string | null;
  analysis_iterations: number | null;
  assigned_to: string | null;
  notes: string | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
}

interface ListResponse {
  items: Incident[];
  total: number;
  page: number;
  size: number;
  open_counts: { critical: number; high: number; medium: number };
}

interface SyncResult {
  created: number;
  false_positives: number;
  skipped: number;
  errors: number;
}

function sevColor(s: string) {
  return s === "critical" ? C.critical : s === "high" ? C.high : C.medium;
}

function statusColor(s: string) {
  if (s === "open") return C.critical;
  if (s === "investigating") return C.high;
  if (s === "resolved") return C.healthy;
  if (s === "false_positive") return C.txMuted;
  return C.txMuted;
}

function verdictColor(v: string | null) {
  if (v === "threat") return C.critical;
  if (v === "false_positive" || v === "benign") return C.healthy;
  return C.txMuted;
}

function Badge({ label, color }: { label: string; color: string }) {
  return (
    <span style={{
      display: "inline-flex", padding: "2px 7px", borderRadius: "4px",
      fontSize: "10px", fontWeight: 700, whiteSpace: "nowrap",
      background: `${color}1a`, color, border: `1px solid ${color}30`,
    }}>
      {label}
    </span>
  );
}

function MethodPill({ method, iterations }: { method: string | null; iterations: number | null }) {
  if (!method) return null;
  const isLLM = method === "llm";
  const isTriage = method === "triage";
  const color = isLLM ? C.accent : isTriage ? C.healthy : C.txMuted;
  const icon = isLLM ? <BrainCircuit size={9} /> : <AlertTriangle size={9} />;
  const label = isLLM ? `AI ×${iterations ?? "?"}` : isTriage ? "rule" : "static";
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: "3px",
      padding: "1px 6px", borderRadius: "10px", fontSize: "9px", fontWeight: 600,
      background: `${color}18`, color, border: `1px solid ${color}30`,
    }}>
      {icon}
      {label}
    </span>
  );
}

function StatCard({ label, value, color, loading }: { label: string; value: number; color: string; loading: boolean }) {
  return (
    <div style={{
      background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px",
      padding: "14px 16px", minWidth: "120px",
    }}>
      <div style={{ fontSize: "26px", fontWeight: 800, color, fontFamily: "monospace" }}>
        {loading ? "…" : value}
      </div>
      <div style={{ fontSize: "10px", color: C.txMuted, marginTop: "2px" }}>{label}</div>
    </div>
  );
}

function Skeleton() {
  return (
    <div style={{ padding: "16px 14px", display: "flex", flexDirection: "column", gap: "8px" }}>
      {[1, 2, 3, 4, 5].map(i => (
        <div key={i} style={{ height: "38px", borderRadius: "4px", background: C.secondary }} />
      ))}
    </div>
  );
}

export default function IncidentsPage() {
  const [data, setData] = useState<ListResponse>({
    items: [], total: 0, page: 0, size: PAGE_SIZE,
    open_counts: { critical: 0, high: 0, medium: 0 },
  });
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [syncResult, setSyncResult] = useState<SyncResult | null>(null);
  const [error, setError] = useState("");
  const [page, setPage] = useState(0);
  const [filterSev, setFilterSev] = useState("");
  const [filterStatus, setFilterStatus] = useState("");
  const [filterRule, setFilterRule] = useState("");
  const [selected, setSelected] = useState<Incident | null>(null);
  const [editStatus, setEditStatus] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [alertDataOpen, setAlertDataOpen] = useState(false);
  const [syncLookback, setSyncLookback] = useState<number | null>(null); // null = all time

  const load = useCallback(() => {
    setLoading(true);
    setError("");
    const p = new URLSearchParams({ page: String(page), size: String(PAGE_SIZE) });
    if (filterSev) p.set("severity", filterSev);
    if (filterStatus) p.set("status", filterStatus);
    if (filterRule) p.set("rule_id", filterRule);
    api.get<ListResponse>(`/incidents?${p}`)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [page, filterSev, filterStatus, filterRule]);

  useEffect(() => { load(); }, [load]);

  const handleSync = () => {
    setSyncing(true);
    setSyncResult(null);
    const p = syncLookback !== null ? `?lookback_hours=${syncLookback}` : "";
    api.post<SyncResult>(`/incidents/sync${p}`)
      .then(r => { setSyncing(false); setSyncResult(r); load(); })
      .catch(() => setSyncing(false));
  };

  const openPanel = (inc: Incident) => {
    setSelected(inc);
    setEditStatus(inc.status);
    setEditNotes(inc.notes ?? "");
    setAlertDataOpen(false);
  };

  const saveUpdate = () => {
    if (!selected) return;
    setSaving(true);
    api.patch<Incident>(`/incidents/${selected.id}`, { status: editStatus, notes: editNotes })
      .then(updated => {
        setSelected(updated);
        setData(d => ({
          ...d,
          items: d.items.map(i => i.id === updated.id ? updated : i),
        }));
        setSaving(false);
      })
      .catch(() => setSaving(false));
  };

  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));

  return (
    <div style={{ display: "flex", height: "100%", overflow: "hidden" }}>
      {/* Main panel */}
      <div style={{ flex: 1, padding: "20px 24px", display: "flex", flexDirection: "column", gap: "14px", overflow: "auto", minWidth: 0 }}>

        {/* Header */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "10px" }}>
          <div>
            <h1 style={{ fontSize: "17px", fontWeight: 800, color: C.txPrimary, margin: 0 }}>Incidents &amp; Alerts</h1>
            <p style={{ fontSize: "12px", color: C.txMuted, margin: "3px 0 0" }}>
              AI-triaged from 123 high-signal rules — {data.total.toLocaleString()} total
            </p>
          </div>

          {/* Sync controls */}
          <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
            {/* Time range selector */}
            <div style={{ display: "flex", gap: "3px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "3px" }}>
              {LOOKBACK_OPTS.map(opt => {
                const active = syncLookback === opt.value;
                return (
                  <button key={opt.label} onClick={() => setSyncLookback(opt.value)} style={{
                    padding: "4px 9px", borderRadius: "4px", border: "none",
                    background: active ? C.accent : "transparent",
                    color: active ? "#fff" : C.txMuted,
                    fontSize: "11px", fontWeight: active ? 700 : 400,
                    cursor: "pointer", fontFamily: "inherit",
                  }}>
                    {opt.label}
                  </button>
                );
              })}
            </div>

            <button onClick={handleSync} disabled={syncing} style={{
              display: "flex", alignItems: "center", gap: "5px",
              padding: "7px 12px", background: syncing ? `${C.accent}0d` : `${C.accent}1a`,
              border: `1px solid ${C.accent}60`, borderRadius: "6px",
              color: C.accent, fontSize: "11px", fontWeight: 600,
              cursor: syncing ? "default" : "pointer", fontFamily: "inherit",
            }}>
              {syncing
                ? <><BrainCircuit size={12} /> Analyzing…</>
                : <><Zap size={12} /> Sync{syncLookback ? ` (${LOOKBACK_OPTS.find(o => o.value === syncLookback)?.label})` : " (All)"}</>
              }
            </button>

            <button onClick={load} style={{
              display: "flex", alignItems: "center", gap: "5px",
              padding: "7px 12px", background: C.card,
              border: `1px solid ${C.border}`, borderRadius: "6px",
              color: C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit",
            }}>
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
        </div>

        {/* Sync result banner */}
        {syncResult && (
          <div style={{
            background: `${C.accent}0d`, border: `1px solid ${C.accent}30`,
            borderRadius: "6px", padding: "10px 14px",
            display: "flex", gap: "16px", alignItems: "center", flexWrap: "wrap",
          }}>
            <BrainCircuit size={14} style={{ color: C.accent, flexShrink: 0 }} />
            <span style={{ fontSize: "12px", color: C.txPrimary, fontWeight: 600 }}>Sync complete</span>
            <span style={{ fontSize: "11px", color: C.healthy }}>✓ {syncResult.created} incidents created</span>
            {syncResult.false_positives > 0 && (
              <span style={{ fontSize: "11px", color: C.txMuted }}>🤖 {syncResult.false_positives} AI-filtered (false positive)</span>
            )}
            {syncResult.skipped > 0 && (
              <span style={{ fontSize: "11px", color: C.txMuted }}>↩ {syncResult.skipped} skipped (dedup)</span>
            )}
            <button onClick={() => setSyncResult(null)} style={{ marginLeft: "auto", background: "transparent", border: "none", cursor: "pointer", color: C.txMuted }}>
              <X size={12} />
            </button>
          </div>
        )}

        {/* Stat cards */}
        <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
          <StatCard label="Open Critical" value={data.open_counts.critical} color={C.critical} loading={loading} />
          <StatCard label="Open High" value={data.open_counts.high} color={C.high} loading={loading} />
          <StatCard label="Open Medium" value={data.open_counts.medium} color={C.medium} loading={loading} />
        </div>

        {/* Filters */}
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
          <select value={filterSev} onChange={e => { setFilterSev(e.target.value); setPage(0); }} style={{
            padding: "5px 10px", background: C.card, border: `1px solid ${C.border}`,
            borderRadius: "5px", color: filterSev ? C.txPrimary : C.txMuted,
            fontSize: "11px", cursor: "pointer", fontFamily: "inherit",
          }}>
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>
          <select value={filterStatus} onChange={e => { setFilterStatus(e.target.value); setPage(0); }} style={{
            padding: "5px 10px", background: C.card, border: `1px solid ${C.border}`,
            borderRadius: "5px", color: filterStatus ? C.txPrimary : C.txMuted,
            fontSize: "11px", cursor: "pointer", fontFamily: "inherit",
          }}>
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>
          <input
            placeholder="Filter by Rule ID…"
            value={filterRule}
            onChange={e => { setFilterRule(e.target.value); setPage(0); }}
            style={{
              padding: "5px 10px", background: C.card, border: `1px solid ${C.border}`,
              borderRadius: "5px", color: C.txPrimary, fontSize: "11px",
              fontFamily: "inherit", outline: "none", width: "150px",
            }}
          />
          {(filterSev || filterStatus || filterRule) && (
            <button onClick={() => { setFilterSev(""); setFilterStatus(""); setFilterRule(""); setPage(0); }} style={{
              padding: "5px 10px", background: "transparent",
              border: `1px solid ${C.border}`, borderRadius: "5px",
              color: C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit",
            }}>
              Clear
            </button>
          )}
        </div>

        {error && (
          <div style={{ background: "#EF44441a", border: "1px solid #EF444440", borderRadius: "6px", padding: "10px 14px", fontSize: "12px", color: C.critical }}>
            {error}
          </div>
        )}

        {/* Table */}
        <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", flex: 1 }}>
          {loading ? <Skeleton /> : data.items.length === 0 ? (
            <div style={{ padding: "64px 24px", textAlign: "center" }}>
              <ShieldAlert size={32} style={{ color: `${C.accent}60`, display: "block", margin: "0 auto 12px" }} />
              <div style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary, marginBottom: "6px" }}>No Incidents</div>
              <div style={{ fontSize: "12px", color: C.txMuted, maxWidth: "380px", margin: "0 auto", lineHeight: 1.6 }}>
                No incidents match the current filters. Use Sync to pull and analyze alerts from OpenSearch.
              </div>
            </div>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Title</th>
                    <th>AI Verdict</th>
                    <th>Category</th>
                    <th>Agent</th>
                    <th>MITRE</th>
                    <th>Time</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map(inc => {
                    const sc = sevColor(inc.severity);
                    const stc = statusColor(inc.status);
                    const vc = verdictColor(inc.analysis_verdict);
                    const isActive = selected?.id === inc.id;
                    return (
                      <tr
                        key={inc.id}
                        onClick={() => openPanel(inc)}
                        style={{ cursor: "pointer", background: isActive ? `${C.accent}0d` : undefined }}
                      >
                        <td><Badge label={inc.severity.toUpperCase()} color={sc} /></td>
                        <td>
                          <div style={{ fontSize: "11px", fontWeight: 600, color: C.txPrimary, maxWidth: "240px" }}>{inc.title}</div>
                          <div style={{ fontSize: "10px", color: C.txMuted, fontFamily: "monospace" }}>Rule {inc.rule_id}</div>
                        </td>
                        <td>
                          <div style={{ display: "flex", flexDirection: "column", gap: "3px" }}>
                            {inc.analysis_verdict
                              ? <Badge label={inc.analysis_verdict.replace(/_/g, " ")} color={vc} />
                              : <span style={{ color: C.txMuted, fontSize: "10px" }}>—</span>
                            }
                            <MethodPill method={inc.analysis_method} iterations={inc.analysis_iterations} />
                          </div>
                        </td>
                        <td><span style={{ fontSize: "11px", color: C.txSecondary }}>{inc.category ?? "—"}</span></td>
                        <td>
                          {inc.agent_name ? (
                            <div>
                              <div style={{ fontSize: "11px", fontWeight: 600, color: C.txPrimary }}>{inc.agent_name}</div>
                              <div style={{ fontSize: "10px", color: C.txMuted, fontFamily: "monospace" }}>{inc.agent_id}</div>
                            </div>
                          ) : <span style={{ color: C.txMuted, fontSize: "11px" }}>—</span>}
                        </td>
                        <td>
                          <div style={{ display: "flex", gap: "3px", flexWrap: "wrap" }}>
                            {inc.mitre_ids.slice(0, 3).map(m => (
                              <span key={m} style={{ fontSize: "9px", padding: "1px 5px", borderRadius: "3px", background: `${C.accent}18`, color: C.accent, fontFamily: "monospace" }}>{m}</span>
                            ))}
                          </div>
                        </td>
                        <td>
                          <span style={{ fontFamily: "monospace", fontSize: "10px", color: C.txMuted, whiteSpace: "nowrap" }}>
                            {inc.alert_timestamp ? new Date(inc.alert_timestamp).toLocaleString() : new Date(inc.created_at).toLocaleString()}
                          </span>
                        </td>
                        <td><Badge label={inc.status.replace(/_/g, " ")} color={stc} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Pagination */}
        {!loading && data.total > PAGE_SIZE && (
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "4px 2px" }}>
            <span style={{ fontSize: "11px", color: C.txMuted }}>Page {page + 1} of {totalPages} ({data.total.toLocaleString()} total)</span>
            <div style={{ display: "flex", gap: "6px" }}>
              <button onClick={() => setPage(p => Math.max(0, p - 1))} disabled={page === 0} style={{
                display: "flex", alignItems: "center", gap: "4px", padding: "5px 10px",
                background: C.card, border: `1px solid ${C.border}`, borderRadius: "5px",
                color: page === 0 ? C.txMuted : C.txPrimary, fontSize: "11px",
                cursor: page === 0 ? "default" : "pointer", fontFamily: "inherit",
              }}>
                <ChevronLeft size={12} /> Prev
              </button>
              <button onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))} disabled={page >= totalPages - 1} style={{
                display: "flex", alignItems: "center", gap: "4px", padding: "5px 10px",
                background: C.card, border: `1px solid ${C.border}`, borderRadius: "5px",
                color: page >= totalPages - 1 ? C.txMuted : C.txPrimary, fontSize: "11px",
                cursor: page >= totalPages - 1 ? "default" : "pointer", fontFamily: "inherit",
              }}>
                Next <ChevronRight size={12} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Detail side panel */}
      {selected && (
        <div style={{
          width: "420px", flexShrink: 0, background: C.secondary,
          borderLeft: `1px solid ${C.border}`, display: "flex",
          flexDirection: "column", overflow: "hidden",
        }}>
          <div style={{
            display: "flex", justifyContent: "space-between", alignItems: "center",
            padding: "14px 16px", borderBottom: `1px solid ${C.border}`,
          }}>
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Badge label={selected.severity.toUpperCase()} color={sevColor(selected.severity)} />
              <span style={{ fontSize: "11px", color: C.txMuted }}>Rule {selected.rule_id}</span>
            </div>
            <button onClick={() => setSelected(null)} style={{
              background: "transparent", border: "none", cursor: "pointer", color: C.txMuted, padding: "2px",
            }}>
              <X size={15} />
            </button>
          </div>

          <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px", display: "flex", flexDirection: "column", gap: "14px" }}>
            <div>
              <div style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary, lineHeight: 1.4 }}>{selected.title}</div>
              {selected.category && <div style={{ fontSize: "11px", color: C.txMuted, marginTop: "4px" }}>{selected.category}</div>}
            </div>

            {/* Meta grid */}
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
              {[
                { label: "Status", value: <Badge label={selected.status.replace(/_/g, " ")} color={statusColor(selected.status)} /> },
                { label: "Agent", value: selected.agent_name ?? "—" },
                { label: "Alert Time", value: selected.alert_timestamp ? new Date(selected.alert_timestamp).toLocaleString() : "—" },
                { label: "Created", value: new Date(selected.created_at).toLocaleString() },
              ].map(r => (
                <div key={r.label} style={{ background: C.card, borderRadius: "6px", padding: "8px 10px" }}>
                  <div style={{ fontSize: "9px", color: C.txMuted, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "3px" }}>{r.label}</div>
                  <div style={{ fontSize: "11px", color: C.txPrimary }}>{r.value}</div>
                </div>
              ))}
            </div>

            {/* AI Analysis verdict */}
            {selected.analysis_verdict && (
              <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "12px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <BrainCircuit size={12} style={{ color: C.accent }} />
                    <span style={{ fontSize: "10px", fontWeight: 600, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em" }}>AI Analysis</span>
                  </div>
                  <MethodPill method={selected.analysis_method} iterations={selected.analysis_iterations} />
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: selected.analysis_reasoning ? "8px" : "0" }}>
                  <Badge
                    label={selected.analysis_verdict.replace(/_/g, " ").toUpperCase()}
                    color={verdictColor(selected.analysis_verdict)}
                  />
                  {selected.analysis_confidence !== null && (
                    <span style={{ fontSize: "10px", color: C.txMuted }}>{selected.analysis_confidence}% confidence</span>
                  )}
                </div>
                {selected.analysis_reasoning && (
                  <div style={{ fontSize: "11px", color: C.txSecondary, lineHeight: 1.6, marginTop: "4px" }}>
                    {selected.analysis_reasoning}
                  </div>
                )}
              </div>
            )}

            {/* MITRE */}
            {selected.mitre_ids.length > 0 && (
              <div>
                <div style={{ fontSize: "10px", color: C.txMuted, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "6px" }}>MITRE ATT&CK</div>
                <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                  {selected.mitre_ids.map(m => (
                    <span key={m} style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.accent}18`, color: C.accent, fontFamily: "monospace", border: `1px solid ${C.accent}30` }}>{m}</span>
                  ))}
                </div>
              </div>
            )}

            {/* Investigation steps */}
            {selected.analysis_steps.length > 0 && (
              <div>
                <div style={{ fontSize: "10px", color: C.txMuted, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "8px" }}>Investigation Steps</div>
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  {selected.analysis_steps.map((step, i) => (
                    <div key={i} style={{ display: "flex", gap: "10px", alignItems: "flex-start" }}>
                      <div style={{
                        flexShrink: 0, width: "20px", height: "20px", borderRadius: "50%",
                        background: `${C.accent}1a`, border: `1px solid ${C.accent}40`,
                        display: "flex", alignItems: "center", justifyContent: "center",
                        fontSize: "9px", fontWeight: 700, color: C.accent, fontFamily: "monospace",
                      }}>{i + 1}</div>
                      <div style={{ fontSize: "11px", color: C.txSecondary, lineHeight: 1.5, paddingTop: "2px" }}>{step}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Raw alert data */}
            {selected.alert_data && (
              <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px" }}>
                <button
                  onClick={() => setAlertDataOpen(o => !o)}
                  style={{
                    width: "100%", display: "flex", justifyContent: "space-between",
                    alignItems: "center", padding: "10px 12px", background: "transparent",
                    border: "none", cursor: "pointer", fontFamily: "inherit",
                  }}
                >
                  <span style={{ fontSize: "10px", fontWeight: 600, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em" }}>Raw Alert Data</span>
                  {alertDataOpen ? <ChevronUp size={12} style={{ color: C.txMuted }} /> : <ChevronDown size={12} style={{ color: C.txMuted }} />}
                </button>
                {alertDataOpen && (
                  <div style={{ borderTop: `1px solid ${C.border}`, padding: "10px 12px" }}>
                    <pre style={{
                      fontSize: "9px", color: C.txSecondary, margin: 0,
                      whiteSpace: "pre-wrap", wordBreak: "break-all", lineHeight: 1.5,
                      maxHeight: "300px", overflowY: "auto",
                    }}>
                      {JSON.stringify(selected.alert_data, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            )}

            {/* Status + notes update */}
            <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "12px" }}>
              <div style={{ fontSize: "10px", color: C.txMuted, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "10px" }}>Update Incident</div>
              <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                <div>
                  <label style={{ fontSize: "10px", color: C.txMuted, display: "block", marginBottom: "4px" }}>Status</label>
                  <select value={editStatus} onChange={e => setEditStatus(e.target.value)} style={{
                    width: "100%", padding: "7px 10px", background: C.secondary,
                    border: `1px solid ${C.border}`, borderRadius: "5px",
                    color: C.txPrimary, fontSize: "11px", fontFamily: "inherit",
                  }}>
                    {VALID_STATUSES.map(s => (
                      <option key={s} value={s}>{s.replace(/_/g, " ")}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: "10px", color: C.txMuted, display: "block", marginBottom: "4px" }}>Notes</label>
                  <textarea
                    value={editNotes}
                    onChange={e => setEditNotes(e.target.value)}
                    rows={4}
                    placeholder="Add investigation notes…"
                    style={{
                      width: "100%", padding: "7px 10px", background: C.secondary,
                      border: `1px solid ${C.border}`, borderRadius: "5px",
                      color: C.txPrimary, fontSize: "11px", fontFamily: "inherit",
                      resize: "vertical", outline: "none", boxSizing: "border-box",
                    }}
                  />
                </div>
                <button onClick={saveUpdate} disabled={saving} style={{
                  padding: "7px 14px", background: C.accent,
                  border: "none", borderRadius: "5px", color: "#fff",
                  fontSize: "11px", fontWeight: 600, cursor: saving ? "default" : "pointer",
                  fontFamily: "inherit", opacity: saving ? 0.7 : 1,
                }}>
                  {saving ? "Saving…" : "Save Changes"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
