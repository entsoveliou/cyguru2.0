"use client";

import { useEffect, useState, useCallback, useMemo } from "react";
import { ScanSearch, RefreshCw, Search, ChevronLeft, ChevronRight, Filter, X } from "lucide-react";
import { BarChart, Bar, Cell, PieChart, Pie, XAxis, YAxis, Tooltip as RTooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { api } from "@/lib/api";
import AlertDrawer from "@/components/AlertDrawer";

const C = { bg:"#090E18", card:"#131D2D", secondary:"#182438", border:"#243247", critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6", healthy:"#22C55E", accent:"#3B82F6", txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B" };
const PAGE_SIZE = 50;

const TIME_OPTS = [
  { label:"1h", value:"1h" }, { label:"6h", value:"6h" }, { label:"24h", value:"24h" },
  { label:"7d", value:"7d" }, { label:"30d", value:"30d" }, { label:"All", value:"" },
];

const RULE_GROUPS = [
  "authentication","sudo","sshd","pam","firewall","iptables",
  "web","apache","nginx","iis","syscheck","fim","sca","policy_monitoring",
  "rootcheck","ids","suricata","snort","windows","ms_defender","powershell",
  "network","syslog","ossec","wazuh",
];

interface Alert {
  _id: string;
  "@timestamp": string;
  rule: { id: string; level: number; description: string; groups?: string[]; mitre?: { tactic?: string[]; id?: string[]; technique?: string[] } };
  agent: { id: string; name: string; ip?: string };
  location?: string;
  full_log?: string;
  data?: Record<string, unknown>;
}
interface AlertsResponse { hits: Alert[]; total: number; }
interface AgentItem { id: string; wazuh_agent_id?: string; agent_name?: string; name?: string; }

function levelColor(l: number) { return l >= 13 ? C.critical : l >= 10 ? C.high : l >= 7 ? C.medium : C.low; }
function levelLabel(l: number) { return l >= 13 ? "Critical" : l >= 10 ? "High" : l >= 7 ? "Medium" : "Low"; }

type SevFilter = ""|"13"|"10"|"7"|"1";
const SEV_MIN: Record<string, number> = { "":0, "13":13, "10":10, "7":7, "1":1 };
const SEV_LABEL: Record<string, string> = { "":"All", "13":"Critical", "10":"High", "7":"Medium", "1":"Low" };

const ChartTip = ({ active, payload, label }: any) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "8px 12px", fontSize: "11px" }}>
      <div style={{ color: C.txMuted, marginBottom: "4px" }}>{label}</div>
      {payload.map((p: any, i: number) => (
        <div key={i} style={{ color: p.color || p.fill || C.txPrimary }}>{p.name || "count"}: <strong>{p.value}</strong></div>
      ))}
    </div>
  );
};

export default function AlertManagementPage() {
  const [data, setData]           = useState<AlertsResponse>({ hits:[], total:0 });
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [page, setPage]           = useState(0);
  const [agents, setAgents]       = useState<AgentItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [timeRange, setTimeRange] = useState("1h");
  const [sev, setSev]             = useState<SevFilter>("");
  const [search, setSearch]       = useState("");
  const [q, setQ]                 = useState("");
  const [ruleId, setRuleId]       = useState("");
  const [qRuleId, setQRuleId]     = useState("");
  const [selGroups, setSelGroups] = useState<string[]>([]);
  const [agentFilter, setAgentFilter] = useState("");
  const [mitreTactic, setMitreTactic] = useState("");
  const [showFilters, setShowFilters] = useState(true);

  useEffect(() => { api.get<AgentItem[]>("/agents/").then(setAgents).catch(() => {}); }, []);

  const load = useCallback(() => {
    setLoading(true); setError("");
    const p = new URLSearchParams({ page: String(page), size: String(PAGE_SIZE) });
    if (timeRange)   p.set("time_range", timeRange);
    if (sev)         p.set("level_min", String(SEV_MIN[sev]));
    if (q)           p.set("search", q);
    if (qRuleId)     p.set("search", (q ? q + " " : "") + qRuleId);
    if (agentFilter) p.set("agent_id", agentFilter);
    if (mitreTactic) p.set("mitre_tactic", mitreTactic);
    selGroups.forEach(g => p.append("rule_groups", g));
    api.get<AlertsResponse>(`/wazuh/alerts?${p}`)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [page, timeRange, sev, q, qRuleId, agentFilter, mitreTactic, selGroups]);

  useEffect(() => { load(); }, [load]);
  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));

  const critical = data.hits.filter(a => a.rule.level >= 13).length;
  const high     = data.hits.filter(a => a.rule.level >= 10 && a.rule.level <= 12).length;
  const medium   = data.hits.filter(a => a.rule.level >= 7 && a.rule.level <= 9).length;
  const low      = data.hits.filter(a => a.rule.level < 7).length;

  const sevChartData = [
    { name: "Critical", value: critical, color: C.critical },
    { name: "High",     value: high,     color: C.high },
    { name: "Medium",   value: medium,   color: C.medium },
    { name: "Low",      value: low,      color: C.low },
  ];

  const groupChartData = useMemo(() => {
    const counts: Record<string, number> = {};
    data.hits.forEach(h => (h.rule.groups ?? []).forEach(g => { counts[g] = (counts[g] || 0) + 1; }));
    return Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 7).map(([group, count]) => ({ group, count }));
  }, [data.hits]);

  function toggleGroup(g: string) { setSelGroups(prev => prev.includes(g) ? prev.filter(x => x !== g) : [...prev, g]); setPage(0); }

  function clearFilters() {
    setTimeRange("1h"); setSev(""); setSearch(""); setQ(""); setRuleId(""); setQRuleId("");
    setSelGroups([]); setAgentFilter(""); setMitreTactic(""); setPage(0);
  }

  const hasActiveFilters = sev || q || qRuleId || selGroups.length || agentFilter || mitreTactic || timeRange !== "1h";

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:"12px" }}>
      {/* Header */}
      <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", flexWrap:"wrap", gap:"10px" }}>
        <div>
          <h1 style={{ fontSize:"17px", fontWeight:800, color:C.txPrimary, margin:0, display:"flex", alignItems:"center", gap:"8px" }}>
            <ScanSearch size={18} style={{ color:C.accent }}/> Alert Management
          </h1>
          <p style={{ fontSize:"12px", color:C.txMuted, margin:"3px 0 0" }}>Full alert browser — {data.total.toLocaleString()} results</p>
        </div>
        <div style={{ display:"flex", gap:"8px" }}>
          {hasActiveFilters && (
            <button onClick={clearFilters} style={{ display:"flex", alignItems:"center", gap:"5px", padding:"7px 12px", background:"transparent", border:`1px solid ${C.medium}60`, borderRadius:"6px", color:C.medium, fontSize:"11px", cursor:"pointer", fontFamily:"inherit" }}>
              <X size={12}/> Clear Filters
            </button>
          )}
          <button onClick={() => setShowFilters(f => !f)} style={{ display:"flex", alignItems:"center", gap:"5px", padding:"7px 12px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"6px", color:C.txMuted, fontSize:"11px", cursor:"pointer", fontFamily:"inherit" }}>
            <Filter size={12}/> {showFilters ? "Hide" : "Show"} Filters
          </button>
          <button onClick={load} style={{ display:"flex", alignItems:"center", gap:"5px", padding:"7px 12px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"6px", color:C.txMuted, fontSize:"11px", cursor:"pointer", fontFamily:"inherit" }}>
            <RefreshCw size={12}/> Refresh
          </button>
        </div>
      </div>

      {/* KPI strip */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(5,1fr)", gap:"10px" }}>
        {[
          { label:"Total",    value:loading?"…":data.total,  color:C.accent },
          { label:"Critical", value:loading?"…":critical,    color:C.critical },
          { label:"High",     value:loading?"…":high,        color:C.high },
          { label:"Medium",   value:loading?"…":medium,      color:C.medium },
          { label:"Low",      value:loading?"…":low,         color:C.low },
        ].map(s => (
          <div key={s.label} style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"14px 16px" }}>
            <div style={{ fontSize:"22px", fontWeight:800, color:s.color, fontFamily:"monospace" }}>{s.value}</div>
            <div style={{ fontSize:"10px", color:C.txMuted, marginTop:"2px", textTransform:"uppercase", letterSpacing:"0.06em" }}>{s.label}</div>
          </div>
        ))}
      </div>

      {/* Charts */}
      {!loading && data.hits.length > 0 && (
        <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:"12px" }}>
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>Top Rule Groups (this page)</div>
            <div style={{ padding:"12px" }}>
              <ResponsiveContainer width="100%" height={120}>
                <BarChart data={groupChartData} layout="vertical" margin={{ top:0, right:8, left:0, bottom:0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" tick={{ fill:C.txMuted, fontSize:9 }} />
                  <YAxis type="category" dataKey="group" tick={{ fill:C.txSecondary, fontSize:9 }} width={90} />
                  <RTooltip content={<ChartTip />} />
                  <Bar dataKey="count" fill={C.accent} radius={[0,3,3,0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>Severity Distribution</div>
            <div style={{ padding:"12px", display:"flex", alignItems:"center", gap:"16px" }}>
              <ResponsiveContainer width="45%" height={120}>
                <PieChart>
                  <Pie data={sevChartData} cx="50%" cy="50%" innerRadius={30} outerRadius={50} paddingAngle={3} dataKey="value">
                    {sevChartData.map((e, i) => <Cell key={i} fill={e.color} />)}
                  </Pie>
                  <RTooltip content={<ChartTip />} />
                </PieChart>
              </ResponsiveContainer>
              <div style={{ display:"flex", flexDirection:"column", gap:"5px" }}>
                {sevChartData.map(s => (
                  <div key={s.name} style={{ display:"flex", alignItems:"center", gap:"6px" }}>
                    <div style={{ width:"7px", height:"7px", borderRadius:"50%", background:s.color }} />
                    <span style={{ fontSize:"10px", color:C.txSecondary }}>{s.name}</span>
                    <span style={{ fontSize:"11px", fontWeight:700, color:s.color, fontFamily:"monospace", marginLeft:"auto" }}>{s.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Filter panel */}
      {showFilters && (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"14px 16px", display:"flex", flexDirection:"column", gap:"12px" }}>
          <div style={{ display:"flex", gap:"16px", flexWrap:"wrap", alignItems:"center" }}>
            <div>
              <div style={{ fontSize:"10px", color:C.txMuted, fontWeight:600, marginBottom:"6px" }}>TIME RANGE</div>
              <div style={{ display:"flex", gap:"4px" }}>
                {TIME_OPTS.map(t => (
                  <button key={t.value} onClick={() => { setTimeRange(t.value); setPage(0); }} style={{ padding:"4px 10px", borderRadius:"4px", border:`1px solid ${timeRange===t.value?C.accent:C.border}`, background:timeRange===t.value?`${C.accent}1a`:"transparent", color:timeRange===t.value?C.accent:C.txMuted, fontSize:"11px", fontWeight:timeRange===t.value?700:400, cursor:"pointer", fontFamily:"inherit" }}>
                    {t.label}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <div style={{ fontSize:"10px", color:C.txMuted, fontWeight:600, marginBottom:"6px" }}>SEVERITY</div>
              <div style={{ display:"flex", gap:"4px" }}>
                {(["","13","10","7","1"] as SevFilter[]).map(s => {
                  const col = s===""?C.accent:levelColor(Number(s));
                  return (
                    <button key={s} onClick={() => { setSev(s); setPage(0); }} style={{ padding:"4px 10px", borderRadius:"4px", border:`1px solid ${sev===s?col:C.border}`, background:sev===s?`${col}1a`:"transparent", color:sev===s?col:C.txMuted, fontSize:"11px", fontWeight:sev===s?700:400, cursor:"pointer", fontFamily:"inherit" }}>
                      {SEV_LABEL[s]}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
          <div style={{ display:"grid", gridTemplateColumns:"1fr auto auto auto", gap:"8px", alignItems:"center" }}>
            <div style={{ display:"flex", alignItems:"center", gap:"6px", background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"5px", padding:"6px 10px" }}>
              <Search size={12} style={{ color:C.txMuted, flexShrink:0 }}/>
              <input value={search} onChange={e => setSearch(e.target.value)} onKeyDown={e => { if(e.key==="Enter"){setQ(search);setPage(0);} }} placeholder="Search description, agent… (Enter)" style={{ background:"transparent", border:"none", outline:"none", fontSize:"12px", color:C.txPrimary, fontFamily:"inherit", width:"100%" }}/>
              {q && <button onClick={() => { setSearch(""); setQ(""); setPage(0); }} style={{ background:"transparent", border:"none", cursor:"pointer", color:C.txMuted, padding:"0", display:"flex" }}><X size={11}/></button>}
            </div>
            <div style={{ display:"flex", alignItems:"center", gap:"6px", background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"5px", padding:"6px 10px", minWidth:"130px" }}>
              <span style={{ fontSize:"10px", color:C.txMuted, fontWeight:600, whiteSpace:"nowrap" }}>Rule ID:</span>
              <input value={ruleId} onChange={e => setRuleId(e.target.value)} onKeyDown={e => { if(e.key==="Enter"){setQRuleId(ruleId);setPage(0);} }} placeholder="e.g. 5503" style={{ background:"transparent", border:"none", outline:"none", fontSize:"12px", color:C.txPrimary, fontFamily:"monospace", width:"80px" }}/>
            </div>
            <select value={agentFilter} onChange={e => { setAgentFilter(e.target.value); setPage(0); }} style={{ background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"5px", padding:"6px 10px", fontSize:"12px", color:agentFilter?C.txPrimary:C.txMuted, fontFamily:"inherit", cursor:"pointer", minWidth:"140px" }}>
              <option value="">All Agents</option>
              {agents.map(a => <option key={a.id} value={a.wazuh_agent_id??a.id}>{a.agent_name??a.name??a.id}</option>)}
            </select>
            <select value={mitreTactic} onChange={e => { setMitreTactic(e.target.value); setPage(0); }} style={{ background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"5px", padding:"6px 10px", fontSize:"12px", color:mitreTactic?C.txPrimary:C.txMuted, fontFamily:"inherit", cursor:"pointer", minWidth:"150px" }}>
              <option value="">All MITRE Tactics</option>
              {["Initial Access","Execution","Persistence","Privilege Escalation","Defense Evasion","Credential Access","Discovery","Lateral Movement","Collection","Command and Control","Exfiltration","Impact","Reconnaissance","Resource Development"].map(t => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <div>
            <div style={{ fontSize:"10px", color:C.txMuted, fontWeight:600, marginBottom:"6px" }}>RULE CATEGORIES</div>
            <div style={{ display:"flex", gap:"5px", flexWrap:"wrap" }}>
              {RULE_GROUPS.map(g => (
                <button key={g} onClick={() => toggleGroup(g)} style={{ padding:"3px 9px", borderRadius:"4px", border:`1px solid ${selGroups.includes(g)?C.accent:C.border}`, background:selGroups.includes(g)?`${C.accent}1a`:"transparent", color:selGroups.includes(g)?C.accent:C.txMuted, fontSize:"10px", fontFamily:"monospace", cursor:"pointer" }}>
                  {g}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {error && <div style={{ background:"#EF44441a", border:"1px solid #EF444440", borderRadius:"6px", padding:"10px 14px", fontSize:"12px", color:C.critical }}>{error}</div>}

      {/* Table */}
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px" }}>
        {loading ? (
          <div style={{ padding:"20px 14px", display:"flex", flexDirection:"column", gap:"8px" }}>{[1,2,3,4,5,6].map(i => <div key={i} style={{ height:"36px", borderRadius:"4px", background:C.secondary }}/>)}</div>
        ) : data.hits.length === 0 ? (
          <div style={{ padding:"64px 24px", textAlign:"center" }}>
            <ScanSearch size={32} style={{ color:`${C.accent}60`, display:"block", margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px", fontWeight:700, color:C.txPrimary, marginBottom:"6px" }}>No Alerts Found</div>
          </div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>Time</th>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>Level</th>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>Rule</th>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>Description</th>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>Agent</th>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>IP</th>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>Groups</th>
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>MITRE</th>
                </tr>
              </thead>
              <tbody>
                {data.hits.map((a, i) => {
                  const col = levelColor(a.rule.level);
                  const tactics = a.rule.mitre?.tactic ?? [];
                  const techIds = a.rule.mitre?.id ?? [];
                  return (
                    <tr key={a._id}
                      onClick={() => setSelectedId(a._id)}
                      style={{ background: i % 2 !== 0 ? `${C.secondary}44` : "transparent", cursor:"pointer", borderBottom:`1px solid ${C.border}44` }}
                      onMouseEnter={e => (e.currentTarget as HTMLTableRowElement).style.background = C.secondary}
                      onMouseLeave={e => (e.currentTarget as HTMLTableRowElement).style.background = i % 2 !== 0 ? `${C.secondary}44` : "transparent"}>
                      <td><span style={{ fontFamily:"monospace", fontSize:"10px", color:C.txMuted, whiteSpace:"nowrap" }}>{new Date(a["@timestamp"]).toLocaleString()}</span></td>
                      <td><span style={{ display:"inline-flex", padding:"2px 7px", borderRadius:"4px", fontSize:"10px", fontWeight:700, background:`${col}1a`, color:col, border:`1px solid ${col}30`, whiteSpace:"nowrap" }}>{a.rule.level} · {levelLabel(a.rule.level)}</span></td>
                      <td><span style={{ fontFamily:"monospace", fontSize:"11px", color:C.accent }}>{a.rule.id}</span></td>
                      <td><span style={{ fontSize:"11px", color:C.txSecondary }}>{a.rule.description.length > 50 ? a.rule.description.slice(0,50)+"…" : a.rule.description}</span></td>
                      <td>
                        <div style={{ fontSize:"11px", fontWeight:600, color:C.txPrimary }}>{a.agent.name}</div>
                      </td>
                      <td><span style={{ fontFamily:"monospace", fontSize:"10px", color:C.txMuted }}>{a.agent.ip ?? "—"}</span></td>
                      <td><div style={{ display:"flex", gap:"3px", flexWrap:"wrap", maxWidth:"140px" }}>{(a.rule.groups??[]).slice(0,2).map(g => <span key={g} style={{ fontSize:"9px", padding:"1px 5px", borderRadius:"3px", background:`${C.accent}18`, color:C.accent, fontFamily:"monospace" }}>{g}</span>)}</div></td>
                      <td>
                        {tactics.length > 0 && (
                          <div>
                            <div style={{ fontSize:"10px", color:C.medium, fontWeight:600 }}>{tactics[0]}</div>
                            {techIds[0] && <div style={{ fontSize:"9px", color:C.txMuted, fontFamily:"monospace" }}>{techIds[0]}</div>}
                          </div>
                        )}
                      </td>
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
        <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"4px 2px" }}>
          <span style={{ fontSize:"11px", color:C.txMuted }}>Page {page+1} of {totalPages} — {data.total.toLocaleString()} alerts</span>
          <div style={{ display:"flex", gap:"6px" }}>
            <button onClick={() => setPage(p => Math.max(0,p-1))} disabled={page===0} style={{ display:"flex", alignItems:"center", gap:"4px", padding:"5px 10px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"5px", color:page===0?C.txMuted:C.txPrimary, fontSize:"11px", cursor:page===0?"default":"pointer", fontFamily:"inherit" }}><ChevronLeft size={12}/> Prev</button>
            <button onClick={() => setPage(p => Math.min(totalPages-1,p+1))} disabled={page>=totalPages-1} style={{ display:"flex", alignItems:"center", gap:"4px", padding:"5px 10px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"5px", color:page>=totalPages-1?C.txMuted:C.txPrimary, fontSize:"11px", cursor:page>=totalPages-1?"default":"pointer", fontFamily:"inherit" }}>Next <ChevronRight size={12}/></button>
          </div>
        </div>
      )}

      <AlertDrawer alertId={selectedId} onClose={() => setSelectedId(null)} />
    </div>
  );
}
