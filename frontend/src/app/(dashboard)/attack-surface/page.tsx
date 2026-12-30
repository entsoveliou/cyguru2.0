"use client";

import { useEffect, useState, useCallback, useMemo } from "react";
import { Globe, RefreshCw, ChevronLeft, ChevronRight } from "lucide-react";
import { BarChart, Bar, Cell, PieChart, Pie, XAxis, YAxis, Tooltip as RTooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { api } from "@/lib/api";
import AlertDrawer from "@/components/AlertDrawer";

const C = { bg:"#090E18", card:"#131D2D", secondary:"#182438", border:"#243247", critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6", healthy:"#22C55E", accent:"#3B82F6", txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B" };
const PAGE_SIZE = 50;
const SURFACE_GROUPS = ["syscheck","rootcheck","sca","policy_monitoring","configuration_assessment","fim"];
const TIME_OPTS = [
  { label:"1h", value:"1h" }, { label:"6h", value:"6h" }, { label:"24h", value:"24h" },
  { label:"7d", value:"7d" }, { label:"30d", value:"30d" }, { label:"All", value:"" },
];

interface Alert {
  _id: string;
  "@timestamp": string;
  rule: { id: string; level: number; description: string; groups?: string[] };
  agent: { id: string; name: string; ip?: string };
  data?: Record<string, string>;
  location?: string;
}
interface AlertsResponse { hits: Alert[]; total: number; }

function levelColor(l: number) { return l >= 13 ? C.critical : l >= 10 ? C.high : l >= 7 ? C.medium : C.low; }
function levelLabel(l: number) { return l >= 13 ? "Critical" : l >= 10 ? "High" : l >= 7 ? "Medium" : "Low"; }

const CAT_COLOR: Record<string, string> = {
  syscheck:C.high, fim:C.high,
  sca:C.medium, policy_monitoring:C.medium, configuration_assessment:C.medium,
  rootcheck:C.critical,
};

const ChartTip = ({ active, payload, label }: any) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"6px", padding:"8px 12px", fontSize:"11px" }}>
      <div style={{ color:C.txMuted, marginBottom:"4px" }}>{label}</div>
      {payload.map((p: any, i: number) => (
        <div key={i} style={{ color:p.color||p.fill||C.txPrimary }}>{p.name||"count"}: <strong>{p.value}</strong></div>
      ))}
    </div>
  );
};

export default function AttackSurfacePage() {
  const [data, setData]           = useState<AlertsResponse>({ hits:[], total:0 });
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [page, setPage]           = useState(0);
  const [timeRange, setTimeRange] = useState("24h");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true); setError("");
    const p = new URLSearchParams({ page: String(page), size: String(PAGE_SIZE) });
    SURFACE_GROUPS.forEach(g => p.append("rule_groups", g));
    if (timeRange) p.set("time_range", timeRange);
    api.get<AlertsResponse>(`/wazuh/alerts?${p}`)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [page, timeRange]);

  useEffect(() => { load(); }, [load]);
  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));

  const fim    = data.hits.filter(a => (a.rule.groups??[]).some(g => ["syscheck","fim"].includes(g))).length;
  const sca    = data.hits.filter(a => (a.rule.groups??[]).some(g => ["sca","policy_monitoring","configuration_assessment"].includes(g))).length;
  const rootch = data.hits.filter(a => (a.rule.groups??[]).includes("rootcheck")).length;

  const critical = data.hits.filter(a => a.rule.level >= 13).length;
  const high     = data.hits.filter(a => a.rule.level >= 10 && a.rule.level < 13).length;
  const medium   = data.hits.filter(a => a.rule.level >= 7 && a.rule.level < 10).length;
  const low      = data.hits.filter(a => a.rule.level < 7).length;

  const categoryBarData = [
    { name:"FIM", count:fim, color:C.high },
    { name:"SCA",  count:sca, color:C.medium },
    { name:"Rootcheck", count:rootch, color:C.critical },
  ];

  const sevData = [
    { name:"Critical", value:critical, color:C.critical },
    { name:"High",     value:high,     color:C.high },
    { name:"Medium",   value:medium,   color:C.medium },
    { name:"Low",      value:low,      color:C.low },
  ];

  const agentBarData = useMemo(() => {
    const counts: Record<string, number> = {};
    data.hits.forEach(h => { counts[h.agent.name] = (counts[h.agent.name]||0) + 1; });
    return Object.entries(counts).sort((a,b) => b[1]-a[1]).slice(0,8).map(([name,count]) => ({ name, count }));
  }, [data.hits]);

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:"12px" }}>
      {/* Header */}
      <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", flexWrap:"wrap", gap:"10px" }}>
        <div>
          <h1 style={{ fontSize:"17px", fontWeight:800, color:C.txPrimary, margin:0, display:"flex", alignItems:"center", gap:"8px" }}>
            <Globe size={18} style={{ color:C.accent }}/> Attack Surface
          </h1>
          <p style={{ fontSize:"12px", color:C.txMuted, margin:"3px 0 0" }}>File integrity, rootkit, and policy compliance events — {data.total.toLocaleString()} total</p>
        </div>
        <div style={{ display:"flex", gap:"8px" }}>
          <div style={{ display:"flex", gap:"4px" }}>
            {TIME_OPTS.map(t => (
              <button key={t.value} onClick={() => { setTimeRange(t.value); setPage(0); }}
                style={{ padding:"4px 10px", borderRadius:"4px", border:`1px solid ${timeRange===t.value?C.accent:C.border}`, background:timeRange===t.value?`${C.accent}1a`:"transparent", color:timeRange===t.value?C.accent:C.txMuted, fontSize:"11px", fontWeight:timeRange===t.value?700:400, cursor:"pointer", fontFamily:"inherit" }}>
                {t.label}
              </button>
            ))}
          </div>
          <button onClick={load} style={{ display:"flex", alignItems:"center", gap:"5px", padding:"7px 12px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"6px", color:C.txMuted, fontSize:"11px", cursor:"pointer", fontFamily:"inherit" }}>
            <RefreshCw size={12}/> Refresh
          </button>
        </div>
      </div>

      {/* KPI strip */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(6,1fr)", gap:"10px" }}>
        {[
          { label:"Total",         value:loading?"…":data.total, color:C.accent },
          { label:"FIM / Syscheck",value:loading?"…":fim,        color:C.high },
          { label:"SCA Checks",    value:loading?"…":sca,        color:C.medium },
          { label:"Rootkit",       value:loading?"…":rootch,     color:C.critical },
          { label:"Critical",      value:loading?"…":critical,   color:C.critical },
          { label:"High",          value:loading?"…":high,       color:C.high },
        ].map(s => (
          <div key={s.label} style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"12px 14px" }}>
            <div style={{ fontSize:"20px", fontWeight:800, color:s.color, fontFamily:"monospace" }}>{s.value}</div>
            <div style={{ fontSize:"10px", color:C.txMuted, marginTop:"2px", lineHeight:1.3 }}>{s.label}</div>
          </div>
        ))}
      </div>

      {/* Charts */}
      {!loading && data.hits.length > 0 && (
        <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr 1fr", gap:"12px" }}>
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>Category Breakdown</div>
            <div style={{ padding:"12px" }}>
              <ResponsiveContainer width="100%" height={120}>
                <BarChart data={categoryBarData} margin={{ top:0, right:4, left:-20, bottom:0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" vertical={false}/>
                  <XAxis dataKey="name" tick={{ fill:C.txMuted, fontSize:9 }}/>
                  <YAxis tick={{ fill:C.txMuted, fontSize:9 }}/>
                  <RTooltip content={<ChartTip />}/>
                  <Bar dataKey="count" radius={[3,3,0,0]}>
                    {categoryBarData.map((e,i) => <Cell key={i} fill={e.color}/>)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>Severity Donut</div>
            <div style={{ padding:"12px", display:"flex", alignItems:"center", gap:"16px" }}>
              <ResponsiveContainer width="45%" height={120}>
                <PieChart>
                  <Pie data={sevData} cx="50%" cy="50%" innerRadius={30} outerRadius={50} paddingAngle={3} dataKey="value">
                    {sevData.map((e,i) => <Cell key={i} fill={e.color}/>)}
                  </Pie>
                  <RTooltip content={<ChartTip />}/>
                </PieChart>
              </ResponsiveContainer>
              <div style={{ display:"flex", flexDirection:"column", gap:"5px" }}>
                {sevData.map(s => (
                  <div key={s.name} style={{ display:"flex", alignItems:"center", gap:"6px" }}>
                    <div style={{ width:"7px", height:"7px", borderRadius:"50%", background:s.color }}/>
                    <span style={{ fontSize:"10px", color:C.txSecondary }}>{s.name}</span>
                    <span style={{ fontSize:"11px", fontWeight:700, color:s.color, fontFamily:"monospace", marginLeft:"auto" }}>{s.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>Top Affected Agents</div>
            <div style={{ padding:"12px" }}>
              <ResponsiveContainer width="100%" height={120}>
                <BarChart data={agentBarData} layout="vertical" margin={{ top:0, right:8, left:0, bottom:0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false}/>
                  <XAxis type="number" tick={{ fill:C.txMuted, fontSize:9 }}/>
                  <YAxis type="category" dataKey="name" tick={{ fill:C.txSecondary, fontSize:9 }} width={80}/>
                  <RTooltip content={<ChartTip />}/>
                  <Bar dataKey="count" fill={C.medium} radius={[0,3,3,0]}/>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {error && <div style={{ background:"#EF44441a", border:"1px solid #EF444440", borderRadius:"6px", padding:"10px 14px", fontSize:"12px", color:C.critical }}>{error}</div>}

      {/* Table */}
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px" }}>
        {loading ? (
          <div style={{ padding:"20px 14px", display:"flex", flexDirection:"column", gap:"8px" }}>{[1,2,3,4,5].map(i => <div key={i} style={{ height:"36px", borderRadius:"4px", background:C.secondary }}/>)}</div>
        ) : data.hits.length === 0 ? (
          <div style={{ padding:"64px 24px", textAlign:"center" }}>
            <Globe size={32} style={{ color:`${C.accent}60`, display:"block", margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px", fontWeight:700, color:C.txPrimary, marginBottom:"6px" }}>No Surface Findings</div>
            <div style={{ fontSize:"12px", color:C.txMuted, maxWidth:"400px", margin:"0 auto", lineHeight:1.6 }}>
              No file integrity, rootkit, or SCA policy events yet. These are generated by Wazuh&apos;s FIM and SCA modules on connected agents.
            </div>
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
                  <th style={{ background:C.secondary, padding:"7px 10px", fontSize:"10px", fontWeight:700, color:C.txMuted, textTransform:"uppercase", letterSpacing:"0.07em" }}>Category</th>
                </tr>
              </thead>
              <tbody>
                {data.hits.map((a, i) => {
                  const col = levelColor(a.rule.level);
                  const cats = (a.rule.groups??[]).filter(g => SURFACE_GROUPS.includes(g));
                  return (
                    <tr key={a._id}
                      onClick={() => setSelectedId(a._id)}
                      style={{ background: i%2!==0?`${C.secondary}44`:"transparent", cursor:"pointer", borderBottom:`1px solid ${C.border}44` }}
                      onMouseEnter={e => (e.currentTarget as HTMLTableRowElement).style.background = C.secondary}
                      onMouseLeave={e => (e.currentTarget as HTMLTableRowElement).style.background = i%2!==0?`${C.secondary}44`:"transparent"}>
                      <td><span style={{ fontFamily:"monospace", fontSize:"10px", color:C.txMuted, whiteSpace:"nowrap" }}>{new Date(a["@timestamp"]).toLocaleString()}</span></td>
                      <td><span style={{ display:"inline-flex", padding:"2px 7px", borderRadius:"4px", fontSize:"10px", fontWeight:700, background:`${col}1a`, color:col, border:`1px solid ${col}30`, whiteSpace:"nowrap" }}>{a.rule.level} · {levelLabel(a.rule.level)}</span></td>
                      <td><span style={{ fontFamily:"monospace", fontSize:"11px", color:C.accent }}>{a.rule.id}</span></td>
                      <td><span style={{ fontSize:"11px", color:C.txSecondary }}>{a.rule.description.length>58?a.rule.description.slice(0,58)+"…":a.rule.description}</span></td>
                      <td>
                        <div style={{ fontSize:"11px", fontWeight:600, color:C.txPrimary }}>{a.agent.name}</div>
                        {a.agent.ip && <div style={{ fontSize:"10px", color:C.txMuted, fontFamily:"monospace" }}>{a.agent.ip}</div>}
                      </td>
                      <td><div style={{ display:"flex", gap:"4px", flexWrap:"wrap" }}>
                        {cats.slice(0,2).map(g => <span key={g} style={{ fontSize:"9px", padding:"1px 5px", borderRadius:"3px", background:`${CAT_COLOR[g]??C.medium}18`, color:CAT_COLOR[g]??C.medium, fontFamily:"monospace" }}>{g}</span>)}
                      </div></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {!loading && data.total > PAGE_SIZE && (
        <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"4px 2px" }}>
          <span style={{ fontSize:"11px", color:C.txMuted }}>Page {page+1} of {totalPages} · click any row for full OpenSearch detail</span>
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
