"use client";

import { useEffect, useState, useCallback } from "react";
import { RefreshCw, X, Shield, CheckCircle, XCircle, Info, Search, ExternalLink } from "lucide-react";
import {
  BarChart, Bar, Cell, PieChart, Pie,
  XAxis, YAxis, CartesianGrid, Tooltip as RTooltip, ResponsiveContainer,
} from "recharts";
import { api } from "@/lib/api";
import AlertDrawer from "@/components/AlertDrawer";

const C = {
  bg: "#090E18", card: "#131D2D", secondary: "#182438", border: "#243247",
  critical: "#EF4444", high: "#F97316", medium: "#F59E0B", low: "#3B82F6",
  healthy: "#22C55E", accent: "#3B82F6",
  txPrimary: "#E5E7EB", txSecondary: "#94A3B8", txMuted: "#64748B",
};

interface Agent { id: string; name: string; status?: string; }
interface Policy {
  policy_id: string; name: string; description: string;
  pass: number; fail: number; invalid: number; total_checks: number;
  score: number; end_scan: string; agent_id: string;
}
interface CheckEnrichment {
  display_title: string; category: string; severity: string;
  why_it_matters: string; remediation: string;
  compliance_frameworks?: string; curated: boolean;
}
interface SCACheck {
  check_id: number; title: string; description: string;
  rationale: string; remediation: string; result: string;
  compliance: Record<string, string[]>; policy_id: string; policy_name: string;
  enrichment: CheckEnrichment | null;
}
interface SCAFailedResponse { checks: SCACheck[]; agent_id: string; total: number; }
interface RelatedAlert {
  _id: string;
  "@timestamp": string;
  rule: { id: string; level: number; description: string };
  agent: { id: string; name: string };
}

const SEV_COLOR: Record<string, string> = {
  critical: C.critical, high: C.high, medium: C.medium, low: C.low,
};
function scoreColor(s: number) { return s >= 80 ? C.healthy : s >= 60 ? C.medium : C.critical; }
function levelColor(l: number) { return l >= 13 ? C.critical : l >= 10 ? C.high : l >= 7 ? C.medium : C.low; }
function levelLabel(l: number) { return l >= 13 ? "CRIT" : l >= 10 ? "HIGH" : l >= 7 ? "MED" : "LOW"; }

function SevBadge({ sev }: { sev: string }) {
  const col = SEV_COLOR[sev.toLowerCase()] ?? C.txMuted;
  return (
    <span style={{ padding: "2px 7px", borderRadius: "4px", fontSize: "10px", fontWeight: 700, background: `${col}1a`, color: col, border: `1px solid ${col}30` }}>
      {sev.charAt(0).toUpperCase() + sev.slice(1)}
    </span>
  );
}

function KpiCard({ label, value, color }: { label: string; value: string | number; color: string }) {
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", padding: "14px 16px" }}>
      <div style={{ fontSize: "22px", fontWeight: 800, color, fontFamily: "monospace" }}>
        {typeof value === "number" ? value.toLocaleString() : value}
      </div>
      <div style={{ fontSize: "10px", color: C.txMuted, marginTop: "2px", textTransform: "uppercase", letterSpacing: "0.06em" }}>{label}</div>
    </div>
  );
}

const ChartTip = ({ active, payload, label }: any) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "8px 12px", fontSize: "11px" }}>
      <div style={{ color: C.txMuted, marginBottom: "4px" }}>{label}</div>
      {payload.map((p: any, i: number) => (
        <div key={i} style={{ color: p.color || p.fill || C.txPrimary }}>
          {p.name || p.dataKey}: <strong>{p.value}</strong>
        </div>
      ))}
    </div>
  );
};

function CardShell({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", overflow: "hidden" }}>
      <div style={{ padding: "10px 14px", borderBottom: `1px solid ${C.border}` }}>
        <span style={{ fontSize: "12px", fontWeight: 700, color: C.txPrimary }}>{title}</span>
      </div>
      <div style={{ padding: "12px" }}>{children}</div>
    </div>
  );
}

export default function CompliancePage() {
  const [agents, setAgents]         = useState<Agent[]>([]);
  const [agentId, setAgentId]       = useState("000");
  const [policies, setPolicies]     = useState<Policy[]>([]);
  const [checks, setChecks]         = useState<SCACheck[]>([]);
  const [loading, setLoading]       = useState(false);
  const [checksLoading, setChecksLoading] = useState(false);
  const [error, setError]           = useState("");
  const [rev, setRev]               = useState(0);
  const [detail, setDetail]         = useState<SCACheck | null>(null);
  const [categoryFilter, setCategoryFilter] = useState("All");

  const [relatedAlerts, setRelatedAlerts]   = useState<RelatedAlert[]>([]);
  const [alertsLoading, setAlertsLoading]   = useState(false);
  const [showAlerts, setShowAlerts]         = useState(false);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);

  useEffect(() => {
    api.get<{ agents: Agent[] }>("/wazuh/agents/live")
      .then(d => {
        const list = (d.agents ?? []).filter(a => a.id !== "000");
        setAgents(list);
        if (list.length > 0) setAgentId(list[0].id);
      }).catch(() => {});
  }, []);

  const loadPolicies = useCallback(async (aid: string) => {
    setLoading(true); setError("");
    try {
      const d = await api.get<{ policies: Policy[] }>(`/wazuh/sca?agent_id=${encodeURIComponent(aid)}`);
      setPolicies(d.policies ?? []);
    } catch (e: unknown) { setError(e instanceof Error ? e.message : "Failed"); }
    finally { setLoading(false); }
  }, []);

  const loadChecks = useCallback(async (aid: string) => {
    setChecksLoading(true);
    try {
      const d = await api.get<SCAFailedResponse>(`/wazuh/sca-failed?agent_id=${encodeURIComponent(aid)}`);
      setChecks(d.checks ?? []);
    } catch {}
    finally { setChecksLoading(false); }
  }, []);

  const loadRelatedAlerts = useCallback(async (chk: SCACheck) => {
    setShowAlerts(true); setAlertsLoading(true); setRelatedAlerts([]);
    try {
      const params = new URLSearchParams({ search: String(chk.check_id), time_range: "30d", size: "20", level_min: "1" });
      params.append("rule_groups", "sca");
      params.append("rule_groups", "policy_monitoring");
      const d = await api.get<{ hits: RelatedAlert[] }>(`/wazuh/alerts?${params}`);
      setRelatedAlerts(d.hits ?? []);
    } catch {}
    finally { setAlertsLoading(false); }
  }, []);

  useEffect(() => {
    loadPolicies(agentId);
    loadChecks(agentId);
    setDetail(null); setCategoryFilter("All"); setShowAlerts(false); setRelatedAlerts([]);
  }, [agentId, rev, loadPolicies, loadChecks]);

  const categories = ["All", ...Array.from(new Set(checks.filter(c => c.enrichment?.category).map(c => c.enrichment!.category)))];
  const filteredChecks = checks.filter(c => categoryFilter === "All" || c.enrichment?.category === categoryFilter);

  const sevCounts = checks.reduce((acc, c) => {
    const s = c.enrichment?.severity?.toLowerCase() ?? "unknown";
    acc[s] = (acc[s] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  const avgScore = policies.length > 0 ? Math.round(policies.reduce((s, p) => s + p.score, 0) / policies.length) : 0;

  const policyBarData = policies.map(p => ({
    name: p.name.length > 26 ? p.name.slice(0, 26) + "…" : p.name,
    score: p.score,
  }));

  const sevDonutData = [
    { name: "Critical", value: sevCounts.critical || 0, color: C.critical },
    { name: "High",     value: sevCounts.high     || 0, color: C.high },
    { name: "Medium",   value: sevCounts.medium   || 0, color: C.medium },
    { name: "Low",      value: sevCounts.low      || 0, color: C.low },
  ].filter(d => d.value > 0);

  const catBarData = categories
    .filter(c => c !== "All")
    .map(cat => ({ name: cat.length > 20 ? cat.slice(0, 20) + "…" : cat, count: checks.filter(c => c.enrichment?.category === cat).length }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  return (
    <div style={{ padding: "20px 24px", display: "flex", flexDirection: "column", gap: "14px" }}>

      {/* Header */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "10px" }}>
        <div>
          <h1 style={{ fontSize: "17px", fontWeight: 800, color: C.txPrimary, margin: 0, display: "flex", alignItems: "center", gap: "8px" }}>
            <Shield size={18} style={{ color: C.accent }} /> Policies &amp; Compliance
          </h1>
          <p style={{ fontSize: "12px", color: C.txMuted, margin: "3px 0 0" }}>
            Security Configuration Assessment — failed checks with enriched remediation guidance
          </p>
        </div>
        <div style={{ display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <label style={{ fontSize: "11px", color: C.txMuted, fontWeight: 600 }}>Agent:</label>
            <select value={agentId} onChange={e => setAgentId(e.target.value)}
              style={{ padding: "6px 10px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "6px", color: C.txPrimary, fontSize: "12px", outline: "none", fontFamily: "inherit" }}>
              <option value="000">000 — Manager</option>
              {agents.map(a => <option key={a.id} value={a.id}>{a.id} — {a.name}</option>)}
            </select>
          </div>
          <button onClick={() => setRev(r => r + 1)}
            style={{ display: "flex", alignItems: "center", gap: "6px", padding: "6px 12px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "6px", color: C.txPrimary, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div style={{ background: `${C.critical}18`, border: `1px solid ${C.critical}30`, borderRadius: "6px", padding: "10px 14px", fontSize: "12px", color: C.critical }}>{error}</div>
      )}

      {/* KPI Cards */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: "10px" }}>
        <KpiCard label="Policies Scanned" value={policies.length}         color={C.accent} />
        <KpiCard label="Avg Score"         value={`${avgScore}%`}          color={scoreColor(avgScore)} />
        <KpiCard label="Failed Checks"     value={checks.length}           color={C.critical} />
        <KpiCard label="Critical Issues"   value={sevCounts.critical || 0} color={C.critical} />
        <KpiCard label="High Issues"       value={sevCounts.high     || 0} color={C.high} />
      </div>

      {/* Charts row */}
      {!loading && policies.length > 0 && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "10px" }}>

          {/* Policy Scores */}
          <CardShell title="Policy Compliance Scores">
            <ResponsiveContainer width="100%" height={160}>
              <BarChart data={policyBarData} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
                <CartesianGrid stroke={C.border} strokeDasharray="3 3" />
                <XAxis dataKey="name" tick={{ fill: C.txMuted, fontSize: 8 }} />
                <YAxis domain={[0, 100]} tick={{ fill: C.txMuted, fontSize: 9 }} />
                <RTooltip content={<ChartTip />} />
                <Bar dataKey="score" radius={[3, 3, 0, 0]}>
                  {policyBarData.map((e, i) => <Cell key={i} fill={scoreColor(e.score)} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </CardShell>

          {/* Severity Donut */}
          <CardShell title="Failed Checks by Severity">
            {sevDonutData.length > 0 ? (
              <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                <ResponsiveContainer width="55%" height={160}>
                  <PieChart>
                    <Pie data={sevDonutData} cx="50%" cy="50%" innerRadius={42} outerRadius={66} paddingAngle={3} dataKey="value">
                      {sevDonutData.map((e, i) => <Cell key={i} fill={e.color} />)}
                    </Pie>
                    <RTooltip content={<ChartTip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div style={{ display: "flex", flexDirection: "column", gap: "7px" }}>
                  {sevDonutData.map(d => (
                    <div key={d.name} style={{ display: "flex", alignItems: "center", gap: "7px" }}>
                      <div style={{ width: "8px", height: "8px", borderRadius: "50%", background: d.color, flexShrink: 0 }} />
                      <span style={{ fontSize: "11px", color: C.txSecondary, flex: 1 }}>{d.name}</span>
                      <span style={{ fontSize: "12px", fontWeight: 700, color: d.color, fontFamily: "monospace" }}>{d.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div style={{ height: 160, display: "flex", alignItems: "center", justifyContent: "center", color: C.txMuted, fontSize: "12px" }}>No failed checks</div>
            )}
          </CardShell>

          {/* Category Breakdown */}
          <CardShell title="Issues by Category">
            {catBarData.length > 0 ? (
              <ResponsiveContainer width="100%" height={160}>
                <BarChart data={catBarData} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
                  <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 9 }} />
                  <YAxis type="category" dataKey="name" width={110} tick={{ fill: C.txSecondary, fontSize: 9 }} />
                  <RTooltip content={<ChartTip />} />
                  <Bar dataKey="count" fill={C.high} radius={[0, 3, 3, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div style={{ height: 160, display: "flex", alignItems: "center", justifyContent: "center", color: C.txMuted, fontSize: "12px" }}>No data</div>
            )}
          </CardShell>
        </div>
      )}

      {/* Loading skeleton */}
      {loading && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "10px" }}>
          {[1, 2, 3].map(i => <div key={i} style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", height: "200px" }} />)}
        </div>
      )}

      {/* Policy cards */}
      {!loading && policies.length > 0 && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(380px, 1fr))", gap: "10px" }}>
          {policies.map(pol => {
            const sc = scoreColor(pol.score);
            return (
              <div key={pol.policy_id} style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", padding: "14px 16px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "8px" }}>
                  <div style={{ flex: 1, minWidth: 0, paddingRight: "12px" }}>
                    <div style={{ fontSize: "12px", fontWeight: 700, color: C.txPrimary }}>{pol.name}</div>
                    {pol.description && <div style={{ fontSize: "10px", color: C.txMuted, marginTop: "2px" }}>{pol.description}</div>}
                  </div>
                  <span style={{ fontSize: "22px", fontWeight: 800, color: sc, fontFamily: "monospace", flexShrink: 0 }}>{pol.score}%</span>
                </div>
                <div style={{ height: "4px", background: C.secondary, borderRadius: "3px", overflow: "hidden", marginBottom: "10px" }}>
                  <div style={{ height: "100%", width: `${pol.score}%`, background: sc, borderRadius: "3px", transition: "width 0.6s ease" }} />
                </div>
                <div style={{ display: "flex", gap: "14px", flexWrap: "wrap" }}>
                  {[{ l: "Passed", v: pol.pass, c: C.healthy, ic: <CheckCircle size={11} /> },
                    { l: "Failed", v: pol.fail, c: C.critical, ic: <XCircle size={11} /> },
                    { l: "Invalid", v: pol.invalid, c: C.txMuted, ic: <Info size={11} /> },
                    { l: "Total", v: pol.total_checks, c: C.txSecondary, ic: <Shield size={11} /> }]
                    .map(({ l, v, c, ic }) => (
                      <div key={l} style={{ display: "flex", alignItems: "center", gap: "5px" }}>
                        <span style={{ color: c, opacity: 0.8 }}>{ic}</span>
                        <span style={{ fontSize: "13px", fontWeight: 700, color: c, fontFamily: "monospace" }}>{v}</span>
                        <span style={{ fontSize: "10px", color: C.txMuted }}>{l}</span>
                      </div>
                    ))}
                  {pol.end_scan && (
                    <div style={{ marginLeft: "auto", fontSize: "10px", color: C.txMuted, alignSelf: "center" }}>
                      Last scan: {new Date(pol.end_scan).toLocaleString()}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {!loading && policies.length === 0 && (
        <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", padding: "36px 24px", textAlign: "center", color: C.txMuted, fontSize: "12px", lineHeight: 1.7 }}>
          No SCA policies found for this agent. Enable Security Configuration Assessment in Wazuh.
        </div>
      )}

      {/* Failed Checks section */}
      {checks.length > 0 && (
        <>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
            <div>
              <div style={{ fontSize: "14px", fontWeight: 700, color: C.txPrimary }}>
                Failed Checks Requiring Attention
                <span style={{ fontSize: "12px", fontWeight: 400, color: C.txMuted, marginLeft: "8px" }}>
                  ({filteredChecks.length}{categoryFilter !== "All" ? ` of ${checks.length}` : ""})
                </span>
              </div>
              <div style={{ fontSize: "11px", color: C.txMuted, marginTop: "2px" }}>
                {sevCounts.critical ? <span style={{ color: C.critical }}>{sevCounts.critical} critical </span> : ""}
                {sevCounts.high ? <span style={{ color: C.high }}>{sevCounts.high} high </span> : ""}
                {sevCounts.medium ? <span style={{ color: C.medium }}>{sevCounts.medium} medium</span> : ""}
              </div>
            </div>
            <div style={{ display: "flex", gap: "5px", flexWrap: "wrap" }}>
              {categories.map(cat => (
                <button key={cat} onClick={() => { setCategoryFilter(cat); setDetail(null); setShowAlerts(false); }}
                  style={{ padding: "4px 10px", borderRadius: "5px", border: `1px solid ${categoryFilter === cat ? C.accent : C.border}`, background: categoryFilter === cat ? `${C.accent}18` : "transparent", color: categoryFilter === cat ? C.accent : C.txMuted, fontSize: "11px", fontWeight: categoryFilter === cat ? 700 : 400, cursor: "pointer", fontFamily: "inherit" }}>
                  {cat}
                </button>
              ))}
            </div>
          </div>

          <div style={{ display: "flex", gap: "10px", minHeight: 0 }}>
            {/* Checks table */}
            <div style={{ flex: detail ? 2 : 1, background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", overflow: "hidden", minWidth: 0 }}>
              {checksLoading ? (
                <div style={{ padding: "20px", display: "flex", flexDirection: "column", gap: "8px" }}>
                  {[1, 2, 3, 4].map(i => <div key={i} style={{ height: "36px", borderRadius: "4px", background: C.secondary }} />)}
                </div>
              ) : (
                <div style={{ maxHeight: "500px", overflowY: "auto" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse" }}>
                    <thead>
                      <tr>
                        {["Check", "Category", "Priority", "Policy", ""].map(h => (
                          <th key={h} style={{ padding: "8px 10px", textAlign: "left", fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.07em", background: C.secondary, borderBottom: `1px solid ${C.border}`, whiteSpace: "nowrap" }}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {filteredChecks.map((chk, i) => {
                        const isSelected = detail?.check_id === chk.check_id && detail?.policy_id === chk.policy_id;
                        const sev = chk.enrichment?.severity;
                        return (
                          <tr key={`${chk.policy_id}-${chk.check_id}-${i}`}
                            onClick={() => { setDetail(isSelected ? null : chk); setShowAlerts(false); setRelatedAlerts([]); }}
                            style={{ cursor: "pointer", background: isSelected ? `${C.accent}10` : i % 2 === 0 ? "transparent" : `${C.secondary}44`, borderBottom: `1px solid ${C.border}44` }}
                            onMouseEnter={e => { if (!isSelected) (e.currentTarget as HTMLTableRowElement).style.background = C.secondary; }}
                            onMouseLeave={e => { if (!isSelected) (e.currentTarget as HTMLTableRowElement).style.background = i % 2 === 0 ? "transparent" : `${C.secondary}44`; }}>
                            <td style={{ padding: "9px 10px", maxWidth: "280px" }}>
                              <div style={{ fontSize: "11px", color: C.txPrimary, fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                {chk.enrichment?.display_title || chk.title}
                              </div>
                            </td>
                            <td style={{ padding: "9px 10px", whiteSpace: "nowrap" }}>
                              <span style={{ fontSize: "10px", color: C.txMuted }}>{chk.enrichment?.category || "General"}</span>
                            </td>
                            <td style={{ padding: "9px 10px", whiteSpace: "nowrap" }}>
                              {sev ? <SevBadge sev={sev} /> : <span style={{ fontSize: "10px", color: C.txMuted }}>—</span>}
                            </td>
                            <td style={{ padding: "9px 10px" }}>
                              <span style={{ fontSize: "10px", color: C.txMuted, fontFamily: "monospace" }}>{chk.policy_name}</span>
                            </td>
                            <td style={{ padding: "9px 10px", textAlign: "center" }}>
                              <span style={{ color: isSelected ? C.accent : C.txMuted, fontSize: "12px" }}>{isSelected ? "▼" : "▶"}</span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Detail panel */}
            {detail && (
              <div style={{ flex: 3, background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", display: "flex", flexDirection: "column", maxHeight: "500px", overflow: "hidden" }}>
                <div style={{ padding: "12px 16px", borderBottom: `1px solid ${C.border}`, display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexShrink: 0 }}>
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: "7px", marginBottom: "4px", flexWrap: "wrap" }}>
                      {detail.enrichment?.category && (
                        <span style={{ fontSize: "10px", background: `${C.accent}1a`, color: C.accent, borderRadius: "4px", padding: "2px 7px", fontWeight: 700 }}>
                          {detail.enrichment.category}
                        </span>
                      )}
                      {detail.enrichment?.severity && <SevBadge sev={detail.enrichment.severity} />}
                      <span style={{ fontSize: "10px", color: C.txMuted, fontFamily: "monospace" }}>ID: {detail.check_id}</span>
                    </div>
                    <div style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary }}>
                      {detail.enrichment?.display_title || detail.title}
                    </div>
                  </div>
                  <button onClick={() => { setDetail(null); setShowAlerts(false); setRelatedAlerts([]); }}
                    style={{ background: "transparent", border: "none", cursor: "pointer", color: C.txMuted, padding: "2px", flexShrink: 0 }}>
                    <X size={14} />
                  </button>
                </div>

                <div style={{ flex: 1, overflowY: "auto", padding: "14px 16px", display: "flex", flexDirection: "column", gap: "12px" }}>
                  {detail.enrichment?.why_it_matters && (
                    <div>
                      <div style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "5px" }}>Why It Matters</div>
                      <div style={{ fontSize: "12px", color: C.txSecondary, lineHeight: "1.65", padding: "10px 12px", background: `${C.critical}08`, border: `1px solid ${C.critical}20`, borderRadius: "6px" }}>
                        {detail.enrichment.why_it_matters}
                      </div>
                    </div>
                  )}

                  {!detail.enrichment?.why_it_matters && detail.rationale && (
                    <div>
                      <div style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "5px" }}>Rationale</div>
                      <div style={{ fontSize: "12px", color: C.txSecondary, lineHeight: "1.65" }}>{detail.rationale}</div>
                    </div>
                  )}

                  <div>
                    <div style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "5px" }}>
                      {detail.enrichment?.curated ? "Remediation Steps" : "Remediation"}
                    </div>
                    <div style={{ background: `${C.healthy}08`, border: `1px solid ${C.healthy}25`, borderRadius: "6px", padding: "10px 12px" }}>
                      {(detail.enrichment?.remediation || detail.remediation || "No remediation guidance available.").split(/\n|\d+\.\s/).filter(Boolean).map((step, i) => (
                        <div key={i} style={{ display: "flex", gap: "8px", marginBottom: "5px", fontSize: "12px", color: C.txSecondary, lineHeight: "1.55" }}>
                          {i > 0 && <span style={{ color: C.healthy, fontWeight: 700, flexShrink: 0 }}>{i}.</span>}
                          <span>{step.trim()}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {(detail.enrichment?.compliance_frameworks || Object.keys(detail.compliance || {}).length > 0) && (
                    <div>
                      <div style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em", marginBottom: "5px" }}>Compliance Mapping</div>
                      <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                        {detail.enrichment?.compliance_frameworks
                          ? detail.enrichment.compliance_frameworks.split(",").map(cf => (
                              <span key={cf} style={{ padding: "2px 8px", background: `${C.medium}18`, border: `1px solid ${C.medium}30`, borderRadius: "4px", fontSize: "10px", color: C.medium, fontWeight: 600 }}>{cf.trim()}</span>
                            ))
                          : Object.entries(detail.compliance || {}).map(([fw, refs]) =>
                              (refs as string[]).map(ref => (
                                <span key={`${fw}-${ref}`} style={{ padding: "2px 8px", background: `${C.medium}18`, border: `1px solid ${C.medium}30`, borderRadius: "4px", fontSize: "10px", color: C.medium, fontWeight: 600 }}>
                                  {fw.toUpperCase()} {ref}
                                </span>
                              ))
                            )
                        }
                      </div>
                    </div>
                  )}

                  <div style={{ borderTop: `1px solid ${C.border}`, paddingTop: "10px", display: "flex", gap: "16px", flexWrap: "wrap" }}>
                    <div>
                      <div style={{ fontSize: "10px", color: C.txMuted }}>Check ID</div>
                      <div style={{ fontFamily: "monospace", fontSize: "11px", color: C.txSecondary }}>{detail.check_id}</div>
                    </div>
                    <div>
                      <div style={{ fontSize: "10px", color: C.txMuted }}>Policy</div>
                      <div style={{ fontSize: "11px", color: C.txSecondary }}>{detail.policy_name}</div>
                    </div>
                    <div>
                      <div style={{ fontSize: "10px", color: C.txMuted }}>Result</div>
                      <div style={{ fontSize: "11px", color: C.critical, fontWeight: 600 }}>{detail.result}</div>
                    </div>
                  </div>

                  {/* Related Alerts button */}
                  <button
                    onClick={() => showAlerts ? setShowAlerts(false) : loadRelatedAlerts(detail)}
                    style={{ display: "flex", alignItems: "center", gap: "6px", padding: "7px 12px", background: showAlerts ? `${C.accent}20` : C.secondary, border: `1px solid ${showAlerts ? C.accent : C.border}`, borderRadius: "6px", color: showAlerts ? C.accent : C.txSecondary, fontSize: "11px", cursor: "pointer", fontFamily: "inherit", width: "fit-content", transition: "all 0.15s" }}>
                    <Search size={12} />
                    {showAlerts ? "Hide Related Alerts" : "View Related Alerts in OpenSearch"}
                  </button>

                  {/* Related alerts list */}
                  {showAlerts && (
                    <div style={{ background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "6px", overflow: "hidden" }}>
                      <div style={{ padding: "8px 12px", borderBottom: `1px solid ${C.border}`, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <span style={{ fontSize: "11px", fontWeight: 700, color: C.txPrimary }}>Related SCA Alerts — last 30 days</span>
                        {!alertsLoading && <span style={{ fontSize: "10px", color: C.txMuted }}>{relatedAlerts.length} found</span>}
                      </div>
                      {alertsLoading ? (
                        <div style={{ padding: "16px", textAlign: "center", color: C.txMuted, fontSize: "12px" }}>Searching OpenSearch…</div>
                      ) : relatedAlerts.length === 0 ? (
                        <div style={{ padding: "14px", textAlign: "center", color: C.txMuted, fontSize: "11px" }}>
                          No related alerts found for check {detail.check_id} in the last 30 days.
                        </div>
                      ) : (
                        relatedAlerts.map((alert, i) => {
                          const lc = levelColor(alert.rule.level);
                          const ll = levelLabel(alert.rule.level);
                          return (
                            <div key={alert._id}
                              onClick={() => setSelectedAlertId(alert._id)}
                              style={{ padding: "8px 12px", borderBottom: i < relatedAlerts.length - 1 ? `1px solid ${C.border}44` : "none", display: "flex", gap: "10px", alignItems: "flex-start", cursor: "pointer" }}
                              onMouseEnter={e => (e.currentTarget.style.background = C.card)}
                              onMouseLeave={e => (e.currentTarget.style.background = "transparent")}>
                              <span style={{ background: `${lc}22`, color: lc, border: `1px solid ${lc}44`, borderRadius: "3px", padding: "1px 5px", fontSize: "9px", fontWeight: 700, fontFamily: "monospace", flexShrink: 0, marginTop: "2px" }}>{ll}</span>
                              <div style={{ flex: 1, minWidth: 0 }}>
                                <div style={{ fontSize: "11px", color: C.txPrimary, fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                  {alert.rule.description}
                                </div>
                                <div style={{ fontSize: "10px", color: C.txMuted, marginTop: "2px" }}>
                                  {alert.agent.name} · {new Date(alert["@timestamp"]).toLocaleString()}
                                </div>
                              </div>
                              <ExternalLink size={11} style={{ color: C.txMuted, flexShrink: 0, marginTop: "3px" }} />
                            </div>
                          );
                        })
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}

      <AlertDrawer alertId={selectedAlertId} onClose={() => setSelectedAlertId(null)} />
    </div>
  );
}
