"use client";

import { useEffect, useState, useCallback, useMemo } from "react";
import {
  ShieldAlert, RefreshCw, ChevronLeft, ChevronRight,
  X, ChevronDown, ChevronUp, Zap, BrainCircuit, AlertTriangle, ExternalLink,
} from "lucide-react";
import {
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip as RTooltip,
  ResponsiveContainer, CartesianGrid,
} from "recharts";
import { api } from "@/lib/api";
import AlertDrawer from "@/components/AlertDrawer";

const C = {
  bg: "#090E18", card: "#131D2D", secondary: "#182438", border: "#243247",
  critical: "#EF4444", high: "#F97316", medium: "#F59E0B",
  low: "#3B82F6", healthy: "#22C55E", accent: "#3B82F6",
  txPrimary: "#E5E7EB", txSecondary: "#94A3B8", txMuted: "#64748B",
};

const PAGE_SIZE = 50;
const VALID_STATUSES = ["open", "investigating", "resolved", "false_positive"];

const LOOKBACK_OPTS = [
  { label: "1h",  value: 1 },
  { label: "6h",  value: 6 },
  { label: "24h", value: 24 },
  { label: "7d",  value: 168 },
  { label: "30d", value: 720 },
  { label: "All", value: null },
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
  // Structured L1 report
  l1_threat_type: string | null;
  l1_kill_chain_phase: string | null;
  l1_affected_assets: string[] | null;
  l1_indicators: string[] | null;
  l1_immediate_actions: string[] | null;
  l1_escalate_to_l2: boolean | null;
  l1_summary: string | null;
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

function sevColor(s: string) { return s === "critical" ? C.critical : s === "high" ? C.high : C.medium; }
function statusColor(s: string) {
  if (s === "open") return C.critical;
  if (s === "investigating") return C.high;
  if (s === "resolved") return C.healthy;
  return C.txMuted;
}
function verdictColor(v: string | null) {
  if (v === "threat") return C.critical;
  if (v === "false_positive" || v === "benign") return C.healthy;
  return C.txMuted;
}

function Badge({ label, color }: { label: string; color: string }) {
  return (
    <span style={{ display: "inline-flex", padding: "2px 7px", borderRadius: "4px", fontSize: "10px", fontWeight: 700, whiteSpace: "nowrap", background: `${color}1a`, color, border: `1px solid ${color}30` }}>
      {label}
    </span>
  );
}

function MethodPill({ method, iterations }: { method: string | null; iterations: number | null }) {
  if (!method) return null;
  const isLLM = method === "llm";
  const color = isLLM ? C.accent : C.healthy;
  const icon = isLLM ? <BrainCircuit size={9} /> : <AlertTriangle size={9} />;
  const label = isLLM ? `AI ×${iterations ?? "?"}` : "rule";
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: "3px", padding: "1px 6px", borderRadius: "10px", fontSize: "9px", fontWeight: 600, background: `${color}18`, color, border: `1px solid ${color}30` }}>
      {icon}{label}
    </span>
  );
}

const ChartTip = ({ active, payload, label }: any) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "8px 12px", fontSize: "11px" }}>
      <div style={{ color: C.txMuted, marginBottom: "4px" }}>{label}</div>
      {payload.map((p: any, i: number) => (
        <div key={i} style={{ color: p.color || p.fill || C.txPrimary }}>{p.name}: <strong>{p.value}</strong></div>
      ))}
    </div>
  );
};

function Skeleton() {
  return (
    <div style={{ padding: "16px 14px", display: "flex", flexDirection: "column", gap: "8px" }}>
      {[1, 2, 3, 4, 5].map(i => <div key={i} style={{ height: "38px", borderRadius: "4px", background: C.secondary }} />)}
    </div>
  );
}

export default function IncidentsPage() {
  const [data, setData] = useState<ListResponse>({ items: [], total: 0, page: 0, size: PAGE_SIZE, open_counts: { critical: 0, high: 0, medium: 0 } });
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
  const [syncLookback, setSyncLookback] = useState<number | null>(null);
  const [rawAlertId, setRawAlertId] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true); setError("");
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
    setSyncing(true); setSyncResult(null);
    const p = syncLookback !== null ? `?lookback_hours=${syncLookback}` : "";
    api.post<SyncResult>(`/incidents/sync${p}`)
      .then(r => { setSyncing(false); setSyncResult(r); load(); })
      .catch(() => setSyncing(false));
  };

  const openPanel = (inc: Incident) => {
    setSelected(inc); setEditStatus(inc.status); setEditNotes(inc.notes ?? ""); setAlertDataOpen(false);
  };

  const saveUpdate = () => {
    if (!selected) return;
    setSaving(true);
    api.patch<Incident>(`/incidents/${selected.id}`, { status: editStatus, notes: editNotes })
      .then(updated => {
        setSelected(updated);
        setData(d => ({ ...d, items: d.items.map(i => i.id === updated.id ? updated : i) }));
        setSaving(false);
      })
      .catch(() => setSaving(false));
  };

  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));

  // Chart data
  const sevData = useMemo(() => [
    { name: "Critical", value: data.open_counts.critical, color: C.critical },
    { name: "High",     value: data.open_counts.high,     color: C.high },
    { name: "Medium",   value: data.open_counts.medium,   color: C.medium },
  ], [data.open_counts]);

  const statusCounts = useMemo(() => {
    const m: Record<string, number> = {};
    data.items.forEach(i => { m[i.status] = (m[i.status] || 0) + 1; });
    return Object.entries(m).map(([status, count]) => ({ status: status.replace(/_/g, " "), count, color: statusColor(status) }));
  }, [data.items]);

  const totalOpen = data.open_counts.critical + data.open_counts.high + data.open_counts.medium;
  const totalInvestigating = data.items.filter(i => i.status === "investigating").length;
  const totalResolved = data.items.filter(i => i.status === "resolved").length;
  const totalFP = data.items.filter(i => i.status === "false_positive").length;

  const kpis = [
    { label: "Total",          value: data.total,         color: C.accent },
    { label: "Open",           value: totalOpen,          color: C.critical },
    { label: "Investigating",  value: totalInvestigating, color: C.high },
    { label: "Resolved",       value: totalResolved,      color: C.healthy },
    { label: "False Positive", value: totalFP,            color: C.txMuted },
  ];

  return (
    <div style={{ display: "flex", height: "100%", overflow: "hidden" }}>
      <div style={{ flex: 1, padding: "20px 24px", display: "flex", flexDirection: "column", gap: "14px", overflow: "auto", minWidth: 0 }}>

        {/* Header */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "10px" }}>
          <div>
            <h1 style={{ fontSize: "17px", fontWeight: 800, color: C.txPrimary, margin: 0, display: "flex", alignItems: "center", gap: "8px" }}>
              <ShieldAlert size={18} style={{ color: C.accent }} /> Incidents &amp; Alerts
            </h1>
            <p style={{ fontSize: "12px", color: C.txMuted, margin: "3px 0 0" }}>AI-triaged · {data.total.toLocaleString()} total incidents</p>
          </div>
          <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
            <div style={{ display: "flex", gap: "3px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "3px" }}>
              {LOOKBACK_OPTS.map(opt => {
                const active = syncLookback === opt.value;
                return (
                  <button key={opt.label} onClick={() => setSyncLookback(opt.value)} style={{ padding: "4px 9px", borderRadius: "4px", border: "none", background: active ? C.accent : "transparent", color: active ? "#fff" : C.txMuted, fontSize: "11px", fontWeight: active ? 700 : 400, cursor: "pointer", fontFamily: "inherit" }}>
                    {opt.label}
                  </button>
                );
              })}
            </div>
            <button onClick={handleSync} disabled={syncing} style={{ display: "flex", alignItems: "center", gap: "5px", padding: "7px 12px", background: syncing ? `${C.accent}0d` : `${C.accent}1a`, border: `1px solid ${C.accent}60`, borderRadius: "6px", color: C.accent, fontSize: "11px", fontWeight: 600, cursor: syncing ? "default" : "pointer", fontFamily: "inherit" }}>
              {syncing ? <><BrainCircuit size={12} /> Analyzing…</> : <><Zap size={12} /> Sync{syncLookback ? ` (${LOOKBACK_OPTS.find(o => o.value === syncLookback)?.label})` : " (All)"}</>}
            </button>
            <button onClick={load} style={{ display: "flex", alignItems: "center", gap: "5px", padding: "7px 12px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", color: C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
        </div>

        {/* Sync banner */}
        {syncResult && (
          <div style={{ background: `${C.accent}0d`, border: `1px solid ${C.accent}30`, borderRadius: "6px", padding: "10px 14px", display: "flex", gap: "16px", alignItems: "center", flexWrap: "wrap" }}>
            <BrainCircuit size={14} style={{ color: C.accent, flexShrink: 0 }} />
            <span style={{ fontSize: "12px", color: C.txPrimary, fontWeight: 600 }}>Sync complete</span>
            <span style={{ fontSize: "11px", color: C.healthy }}>✓ {syncResult.created} created</span>
            {syncResult.false_positives > 0 && <span style={{ fontSize: "11px", color: C.txMuted }}>🤖 {syncResult.false_positives} AI-filtered</span>}
            {syncResult.skipped > 0 && <span style={{ fontSize: "11px", color: C.txMuted }}>↩ {syncResult.skipped} skipped</span>}
            <button onClick={() => setSyncResult(null)} style={{ marginLeft: "auto", background: "transparent", border: "none", cursor: "pointer", color: C.txMuted }}><X size={12} /></button>
          </div>
        )}

        {/* KPI strip */}
        <div style={{ display: "grid", gridTemplateColumns: "repeat(5,1fr)", gap: "10px" }}>
          {kpis.map(k => (
            <div key={k.label} style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", padding: "14px 16px" }}>
              <div style={{ fontSize: "22px", fontWeight: 800, color: k.color, fontFamily: "monospace" }}>{loading ? "…" : k.value.toLocaleString()}</div>
              <div style={{ fontSize: "10px", color: C.txMuted, marginTop: "2px", textTransform: "uppercase", letterSpacing: "0.06em" }}>{k.label}</div>
            </div>
          ))}
        </div>

        {/* Charts row */}
        {!loading && data.total > 0 && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
            {/* Severity donut */}
            <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", overflow: "hidden" }}>
              <div style={{ padding: "10px 14px", borderBottom: `1px solid ${C.border}`, fontSize: "12px", fontWeight: 700, color: C.txPrimary }}>Open by Severity</div>
              <div style={{ padding: "12px", display: "flex", alignItems: "center", gap: "16px" }}>
                <ResponsiveContainer width="50%" height={130}>
                  <PieChart>
                    <Pie data={sevData} cx="50%" cy="50%" innerRadius={35} outerRadius={55} paddingAngle={3} dataKey="value">
                      {sevData.map((e, i) => <Cell key={i} fill={e.color} />)}
                    </Pie>
                    <RTooltip content={<ChartTip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  {sevData.map(s => (
                    <div key={s.name} style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                      <div style={{ width: "8px", height: "8px", borderRadius: "50%", background: s.color, flexShrink: 0 }} />
                      <span style={{ fontSize: "11px", color: C.txSecondary }}>{s.name}</span>
                      <span style={{ fontSize: "12px", fontWeight: 700, color: s.color, fontFamily: "monospace", marginLeft: "auto" }}>{s.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
            {/* Status bar chart */}
            <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", overflow: "hidden" }}>
              <div style={{ padding: "10px 14px", borderBottom: `1px solid ${C.border}`, fontSize: "12px", fontWeight: 700, color: C.txPrimary }}>Status Distribution</div>
              <div style={{ padding: "12px" }}>
                <ResponsiveContainer width="100%" height={130}>
                  <BarChart data={statusCounts} layout="vertical" margin={{ top: 0, right: 8, left: 8, bottom: 0 }}>
                    <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
                    <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 10 }} />
                    <YAxis type="category" dataKey="status" tick={{ fill: C.txSecondary, fontSize: 10 }} width={80} />
                    <RTooltip content={<ChartTip />} />
                    <Bar dataKey="count" radius={[0, 3, 3, 0]}>
                      {statusCounts.map((e, i) => <Cell key={i} fill={e.color} />)}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        )}

        {/* Filters */}
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
          {[
            { label: "All Severities", value: "" },
            { label: "Critical", value: "critical" },
            { label: "High", value: "high" },
            { label: "Medium", value: "medium" },
          ].map(o => (
            <button key={o.value} onClick={() => { setFilterSev(o.value); setPage(0); }} style={{ padding: "5px 11px", borderRadius: "5px", border: `1px solid ${filterSev === o.value ? C.accent : C.border}`, background: filterSev === o.value ? `${C.accent}1a` : "transparent", color: filterSev === o.value ? C.accent : C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
              {o.label}
            </button>
          ))}
          <div style={{ width: "1px", height: "20px", background: C.border }} />
          <select value={filterStatus} onChange={e => { setFilterStatus(e.target.value); setPage(0); }} style={{ padding: "5px 10px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "5px", color: filterStatus ? C.txPrimary : C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
            <option value="">All Statuses</option>
            {VALID_STATUSES.map(s => <option key={s} value={s}>{s.replace(/_/g, " ")}</option>)}
          </select>
          <input placeholder="Filter by Rule ID…" value={filterRule} onChange={e => { setFilterRule(e.target.value); setPage(0); }} style={{ padding: "5px 10px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txPrimary, fontSize: "11px", fontFamily: "inherit", outline: "none", width: "150px" }} />
          {(filterSev || filterStatus || filterRule) && (
            <button onClick={() => { setFilterSev(""); setFilterStatus(""); setFilterRule(""); setPage(0); }} style={{ padding: "5px 10px", background: "transparent", border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
              Clear
            </button>
          )}
        </div>

        {error && <div style={{ background: "#EF44441a", border: "1px solid #EF444440", borderRadius: "6px", padding: "10px 14px", fontSize: "12px", color: C.critical }}>{error}</div>}

        {/* Table */}
        <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", flex: 1 }}>
          {loading ? <Skeleton /> : data.items.length === 0 ? (
            <div style={{ padding: "64px 24px", textAlign: "center" }}>
              <ShieldAlert size={32} style={{ color: `${C.accent}60`, display: "block", margin: "0 auto 12px" }} />
              <div style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary, marginBottom: "6px" }}>No Incidents</div>
              <div style={{ fontSize: "12px", color: C.txMuted, maxWidth: "380px", margin: "0 auto", lineHeight: 1.6 }}>Use Sync to pull and analyze alerts from OpenSearch.</div>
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
                  {data.items.map((inc, i) => {
                    const sc = sevColor(inc.severity);
                    const stc = statusColor(inc.status);
                    const vc = verdictColor(inc.analysis_verdict);
                    const isActive = selected?.id === inc.id;
                    return (
                      <tr key={inc.id} onClick={() => openPanel(inc)}
                        style={{ cursor: "pointer", background: isActive ? `${C.accent}0d` : i % 2 !== 0 ? `${C.secondary}44` : "transparent", borderBottom: `1px solid ${C.border}44` }}
                        onMouseEnter={e => { if (!isActive) (e.currentTarget as HTMLTableRowElement).style.background = C.secondary; }}
                        onMouseLeave={e => { if (!isActive) (e.currentTarget as HTMLTableRowElement).style.background = i % 2 !== 0 ? `${C.secondary}44` : "transparent"; }}>
                        <td><Badge label={inc.severity.toUpperCase()} color={sc} /></td>
                        <td>
                          <div style={{ fontSize: "11px", fontWeight: 600, color: C.txPrimary, maxWidth: "240px" }}>{inc.title.length > 55 ? inc.title.slice(0, 55) + "…" : inc.title}</div>
                          <div style={{ fontSize: "10px", color: C.txMuted, fontFamily: "monospace" }}>Rule {inc.rule_id}</div>
                        </td>
                        <td>
                          <div style={{ display: "flex", flexDirection: "column", gap: "3px" }}>
                            {inc.analysis_verdict ? <Badge label={inc.analysis_verdict.replace(/_/g, " ")} color={vc} /> : <span style={{ color: C.txMuted, fontSize: "10px" }}>—</span>}
                            <div style={{ display: "flex", gap: "3px", flexWrap: "wrap" }}>
                              <MethodPill method={inc.analysis_method} iterations={inc.analysis_iterations} />
                              {inc.l1_escalate_to_l2 && <span style={{ fontSize: "9px", padding: "1px 5px", borderRadius: "3px", background: `${C.critical}1a`, color: C.critical, fontWeight: 700 }}>L2</span>}
                            </div>
                            {inc.l1_threat_type && inc.l1_threat_type !== "unknown" && (
                              <span style={{ fontSize: "9px", color: C.high, fontFamily: "monospace" }}>{inc.l1_threat_type.replace(/_/g, " ")}</span>
                            )}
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
                            {inc.mitre_ids.slice(0, 2).map(m => <span key={m} style={{ fontSize: "9px", padding: "1px 5px", borderRadius: "3px", background: `${C.accent}18`, color: C.accent, fontFamily: "monospace" }}>{m}</span>)}
                          </div>
                        </td>
                        <td><span style={{ fontFamily: "monospace", fontSize: "10px", color: C.txMuted, whiteSpace: "nowrap" }}>{new Date(inc.alert_timestamp ?? inc.created_at).toLocaleString()}</span></td>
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
              <button onClick={() => setPage(p => Math.max(0, p - 1))} disabled={page === 0} style={{ display: "flex", alignItems: "center", gap: "4px", padding: "5px 10px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "5px", color: page === 0 ? C.txMuted : C.txPrimary, fontSize: "11px", cursor: page === 0 ? "default" : "pointer", fontFamily: "inherit" }}>
                <ChevronLeft size={12} /> Prev
              </button>
              <button onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))} disabled={page >= totalPages - 1} style={{ display: "flex", alignItems: "center", gap: "4px", padding: "5px 10px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "5px", color: page >= totalPages - 1 ? C.txMuted : C.txPrimary, fontSize: "11px", cursor: page >= totalPages - 1 ? "default" : "pointer", fontFamily: "inherit" }}>
                Next <ChevronRight size={12} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Detail side panel */}
      {selected && (
        <div style={{ width: "420px", flexShrink: 0, background: C.secondary, borderLeft: `1px solid ${C.border}`, display: "flex", flexDirection: "column", overflow: "hidden" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "14px 16px", borderBottom: `1px solid ${C.border}` }}>
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Badge label={selected.severity.toUpperCase()} color={sevColor(selected.severity)} />
              <span style={{ fontSize: "11px", color: C.txMuted }}>Rule {selected.rule_id}</span>
            </div>
            <button onClick={() => setSelected(null)} style={{ background: "transparent", border: "none", cursor: "pointer", color: C.txMuted, padding: "2px" }}><X size={15} /></button>
          </div>

          <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px", display: "flex", flexDirection: "column", gap: "14px" }}>
            <div>
              <div style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary, lineHeight: 1.4 }}>{selected.title}</div>
              {selected.category && <div style={{ fontSize: "11px", color: C.txMuted, marginTop: "4px" }}>{selected.category}</div>}
            </div>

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

            {selected.analysis_verdict && (
              <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "12px", display: "flex", flexDirection: "column", gap: "10px" }}>
                {/* Header row */}
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <BrainCircuit size={12} style={{ color: C.accent }} />
                    <span style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em" }}>L1 Analysis Report</span>
                  </div>
                  <MethodPill method={selected.analysis_method} iterations={selected.analysis_iterations} />
                </div>

                {/* Verdict + confidence + escalation flag */}
                <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                  <Badge label={selected.analysis_verdict.replace(/_/g, " ").toUpperCase()} color={verdictColor(selected.analysis_verdict)} />
                  {selected.analysis_confidence !== null && <span style={{ fontSize: "10px", color: C.txMuted }}>{selected.analysis_confidence}% confidence</span>}
                  {selected.l1_escalate_to_l2 && (
                    <span style={{ display: "inline-flex", alignItems: "center", gap: "3px", fontSize: "10px", fontWeight: 700, color: C.critical, background: `${C.critical}18`, border: `1px solid ${C.critical}40`, borderRadius: "4px", padding: "2px 6px" }}>
                      ⬆ ESCALATE TO L2
                    </span>
                  )}
                </div>

                {/* Threat classification row */}
                {(selected.l1_threat_type || selected.l1_kill_chain_phase) && (
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                    {selected.l1_threat_type && selected.l1_threat_type !== "unknown" && (
                      <span style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.high}1a`, color: C.high, border: `1px solid ${C.high}30`, fontWeight: 600 }}>
                        {selected.l1_threat_type.replace(/_/g, " ")}
                      </span>
                    )}
                    {selected.l1_kill_chain_phase && selected.l1_kill_chain_phase !== "unknown" && (
                      <span style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.medium}1a`, color: C.medium, border: `1px solid ${C.medium}30` }}>
                        {selected.l1_kill_chain_phase.replace(/_/g, " ")}
                      </span>
                    )}
                  </div>
                )}

                {/* Summary */}
                {(selected.l1_summary || selected.analysis_reasoning) && (
                  <div style={{ fontSize: "11px", color: C.txSecondary, lineHeight: 1.6, borderLeft: `2px solid ${C.accent}40`, paddingLeft: "10px" }}>
                    {selected.l1_summary || selected.analysis_reasoning}
                  </div>
                )}

                {/* Indicators */}
                {selected.l1_indicators && selected.l1_indicators.length > 0 && (
                  <div>
                    <div style={{ fontSize: "9px", color: C.txMuted, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.07em", marginBottom: "5px" }}>Evidence</div>
                    <div style={{ display: "flex", flexDirection: "column", gap: "3px" }}>
                      {selected.l1_indicators.map((ind, i) => (
                        <div key={i} style={{ display: "flex", gap: "7px", alignItems: "flex-start", fontSize: "11px", color: C.txSecondary, lineHeight: 1.5 }}>
                          <span style={{ color: C.critical, flexShrink: 0, marginTop: "2px" }}>▸</span>
                          {ind}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Affected assets */}
                {selected.l1_affected_assets && selected.l1_affected_assets.length > 0 && (
                  <div>
                    <div style={{ fontSize: "9px", color: C.txMuted, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.07em", marginBottom: "5px" }}>Affected Assets</div>
                    <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                      {selected.l1_affected_assets.map((a, i) => (
                        <span key={i} style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.medium}1a`, color: C.medium, border: `1px solid ${C.medium}30`, fontFamily: "monospace" }}>{a}</span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Immediate actions */}
                {selected.l1_immediate_actions && selected.l1_immediate_actions.length > 0 && (
                  <div>
                    <div style={{ fontSize: "9px", color: C.txMuted, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.07em", marginBottom: "5px" }}>Immediate Actions</div>
                    <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
                      {selected.l1_immediate_actions.map((action, i) => (
                        <div key={i} style={{ display: "flex", gap: "8px", alignItems: "flex-start" }}>
                          <div style={{ flexShrink: 0, width: "18px", height: "18px", borderRadius: "50%", background: `${C.healthy}1a`, border: `1px solid ${C.healthy}40`, display: "flex", alignItems: "center", justifyContent: "center", fontSize: "9px", fontWeight: 700, color: C.healthy, fontFamily: "monospace", marginTop: "1px" }}>{i + 1}</div>
                          <div style={{ fontSize: "11px", color: C.txSecondary, lineHeight: 1.5, paddingTop: "1px" }}>{action}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {selected.mitre_ids.length > 0 && (
              <div>
                <div style={{ fontSize: "10px", color: C.txMuted, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "6px" }}>MITRE ATT&amp;CK</div>
                <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                  {selected.mitre_ids.map(m => <span key={m} style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.accent}18`, color: C.accent, fontFamily: "monospace", border: `1px solid ${C.accent}30` }}>{m}</span>)}
                </div>
              </div>
            )}

            {selected.analysis_steps.length > 0 && (
              <div>
                <div style={{ fontSize: "10px", color: C.txMuted, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "8px" }}>Investigation Steps</div>
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  {selected.analysis_steps.map((step, i) => (
                    <div key={i} style={{ display: "flex", gap: "10px", alignItems: "flex-start" }}>
                      <div style={{ flexShrink: 0, width: "20px", height: "20px", borderRadius: "50%", background: `${C.accent}1a`, border: `1px solid ${C.accent}40`, display: "flex", alignItems: "center", justifyContent: "center", fontSize: "9px", fontWeight: 700, color: C.accent, fontFamily: "monospace" }}>{i + 1}</div>
                      <div style={{ fontSize: "11px", color: C.txSecondary, lineHeight: 1.5, paddingTop: "2px" }}>{step}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* View raw alert link */}
            {selected.alert_id && (
              <button onClick={() => setRawAlertId(selected.alert_id)} style={{ display: "flex", alignItems: "center", gap: "6px", padding: "8px 12px", background: `${C.accent}0d`, border: `1px solid ${C.accent}30`, borderRadius: "6px", color: C.accent, fontSize: "11px", fontWeight: 600, cursor: "pointer", fontFamily: "inherit", width: "100%" }}>
                <ExternalLink size={12} /> View Raw Alert in OpenSearch
              </button>
            )}

            {selected.alert_data && (
              <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px" }}>
                <button onClick={() => setAlertDataOpen(o => !o)} style={{ width: "100%", display: "flex", justifyContent: "space-between", alignItems: "center", padding: "10px 12px", background: "transparent", border: "none", cursor: "pointer", fontFamily: "inherit" }}>
                  <span style={{ fontSize: "10px", fontWeight: 600, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em" }}>Stored Alert Data</span>
                  {alertDataOpen ? <ChevronUp size={12} style={{ color: C.txMuted }} /> : <ChevronDown size={12} style={{ color: C.txMuted }} />}
                </button>
                {alertDataOpen && (
                  <div style={{ borderTop: `1px solid ${C.border}`, padding: "10px 12px" }}>
                    <pre style={{ fontSize: "9px", color: C.txSecondary, margin: 0, whiteSpace: "pre-wrap", wordBreak: "break-all", lineHeight: 1.5, maxHeight: "300px", overflowY: "auto" }}>
                      {JSON.stringify(selected.alert_data, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            )}

            <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "12px" }}>
              <div style={{ fontSize: "10px", color: C.txMuted, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "10px" }}>Update Incident</div>
              <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                <div>
                  <label style={{ fontSize: "10px", color: C.txMuted, display: "block", marginBottom: "4px" }}>Status</label>
                  <select value={editStatus} onChange={e => setEditStatus(e.target.value)} style={{ width: "100%", padding: "7px 10px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txPrimary, fontSize: "11px", fontFamily: "inherit" }}>
                    {VALID_STATUSES.map(s => <option key={s} value={s}>{s.replace(/_/g, " ")}</option>)}
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: "10px", color: C.txMuted, display: "block", marginBottom: "4px" }}>Notes</label>
                  <textarea value={editNotes} onChange={e => setEditNotes(e.target.value)} rows={4} placeholder="Add investigation notes…" style={{ width: "100%", padding: "7px 10px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txPrimary, fontSize: "11px", fontFamily: "inherit", resize: "vertical", outline: "none", boxSizing: "border-box" }} />
                </div>
                <button onClick={saveUpdate} disabled={saving} style={{ padding: "7px 14px", background: C.accent, border: "none", borderRadius: "5px", color: "#fff", fontSize: "11px", fontWeight: 600, cursor: saving ? "default" : "pointer", fontFamily: "inherit", opacity: saving ? 0.7 : 1 }}>
                  {saving ? "Saving…" : "Save Changes"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <AlertDrawer alertId={rawAlertId} onClose={() => setRawAlertId(null)} />
    </div>
  );
}
