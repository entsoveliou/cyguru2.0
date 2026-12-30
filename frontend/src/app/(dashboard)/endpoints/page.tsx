"use client";
import { useEffect, useState, useCallback, useMemo } from "react";
import { Monitor, RefreshCw, Search, X, ChevronLeft, ChevronRight, Wifi, WifiOff, Clock, HelpCircle, ChevronDown } from "lucide-react";
import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip as RTooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { api } from "@/lib/api";

const C = { card:"#131D2D", secondary:"#182438", border:"#243247", critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6", healthy:"#22C55E", accent:"#3B82F6", txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B" };

interface WazuhAgent {
  id: string; name: string; ip?: string; registerIP?: string;
  status: "active"|"disconnected"|"never_connected"|"pending";
  os?: { name?: string; platform?: string; version?: string; arch?: string };
  version?: string; lastKeepAlive?: string; dateAdd?: string;
  group?: string[]; manager?: string; node_name?: string;
}
interface AgentsResp { agents: WazuhAgent[]; total: number; error?: string; }

function statusColor(s: string) {
  if (s==="active") return C.healthy;
  if (s==="disconnected") return C.critical;
  if (s==="pending") return C.medium;
  return C.txMuted;
}
function statusIcon(s: string) {
  if (s==="active") return <Wifi size={11}/>;
  if (s==="disconnected") return <WifiOff size={11}/>;
  if (s==="pending") return <Clock size={11}/>;
  return <HelpCircle size={11}/>;
}
function timeAgo(ts?: string) {
  if (!ts || ts==="9999-12-31T23:59:59+00:00") return "—";
  const diff = Date.now() - new Date(ts).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h/24)}d ago`;
}

const STATUS_FILTERS = ["all","active","disconnected","pending","never_connected"];
const PAGE = 50;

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

export default function EndpointsPage() {
  const [data, setData]       = useState<AgentsResp>({ agents:[], total:0 });
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [status, setStatus]   = useState("");
  const [search, setSearch]   = useState("");
  const [q, setQ]             = useState("");
  const [page, setPage]       = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true); setError("");
    const p = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE) });
    if (status) p.set("status", status);
    if (q)      p.set("search", q);
    api.get<AgentsResp>(`/wazuh/agents/live?${p}`)
      .then(d => { setData(d); setLoading(false); if (d.error) setError(d.error); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [status, q, page]);

  useEffect(() => { load(); }, [load]);

  const counts = { active:0, disconnected:0, pending:0, never:0 };
  data.agents.forEach(a => {
    if (a.status==="active") counts.active++;
    else if (a.status==="disconnected") counts.disconnected++;
    else if (a.status==="pending") counts.pending++;
    else counts.never++;
  });

  const statusPieData = [
    { name:"Active",          value:counts.active,       color:C.healthy },
    { name:"Disconnected",    value:counts.disconnected,  color:C.critical },
    { name:"Pending",         value:counts.pending,       color:C.medium },
    { name:"Never Connected", value:counts.never,         color:C.txMuted },
  ].filter(d => d.value > 0);

  const osBarData = useMemo(() => {
    const counts: Record<string, number> = {};
    data.agents.forEach(a => {
      const p = a.os?.platform ?? a.os?.name ?? "unknown";
      counts[p] = (counts[p]||0) + 1;
    });
    return Object.entries(counts).sort((a,b) => b[1]-a[1]).slice(0,8).map(([name,count]) => ({ name, count }));
  }, [data.agents]);

  const versionBarData = useMemo(() => {
    const counts: Record<string, number> = {};
    data.agents.forEach(a => {
      const v = (a.version ?? "unknown").split(" ").slice(0,2).join(" ");
      counts[v] = (counts[v]||0) + 1;
    });
    return Object.entries(counts).sort((a,b) => b[1]-a[1]).slice(0,6).map(([name,count]) => ({ name, count }));
  }, [data.agents]);

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:"12px" }}>
      {/* Header */}
      <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", flexWrap:"wrap", gap:"10px" }}>
        <div>
          <h1 style={{ fontSize:"17px", fontWeight:800, color:C.txPrimary, margin:0, display:"flex", alignItems:"center", gap:"8px" }}>
            <Monitor size={18} style={{ color:C.accent }}/> Endpoint Security
          </h1>
          <p style={{ fontSize:"12px", color:C.txMuted, margin:"3px 0 0" }}>Live Wazuh agents — {data.total} total</p>
        </div>
        <button onClick={load} style={{ display:"flex", alignItems:"center", gap:"5px", padding:"7px 12px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"6px", color:C.txMuted, fontSize:"11px", cursor:"pointer", fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      {/* KPI strip */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:"10px" }}>
        {[
          { label:"Active",          value:loading?"…":counts.active,      color:C.healthy },
          { label:"Disconnected",    value:loading?"…":counts.disconnected, color:C.critical },
          { label:"Pending",         value:loading?"…":counts.pending,      color:C.medium },
          { label:"Never Connected", value:loading?"…":counts.never,        color:C.txMuted },
        ].map(s => (
          <div key={s.label} style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"12px 16px" }}>
            <div style={{ fontSize:"22px", fontWeight:800, color:s.color, fontFamily:"monospace" }}>{s.value}</div>
            <div style={{ fontSize:"10px", color:C.txMuted, marginTop:"2px" }}>{s.label}</div>
          </div>
        ))}
      </div>

      {/* Charts */}
      {!loading && data.agents.length > 0 && (
        <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr 1fr", gap:"12px" }}>
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>Agent Status</div>
            <div style={{ padding:"12px", display:"flex", alignItems:"center", gap:"16px" }}>
              <ResponsiveContainer width="45%" height={120}>
                <PieChart>
                  <Pie data={statusPieData} cx="50%" cy="50%" innerRadius={30} outerRadius={50} paddingAngle={3} dataKey="value">
                    {statusPieData.map((e,i) => <Cell key={i} fill={e.color}/>)}
                  </Pie>
                  <RTooltip content={<ChartTip />}/>
                </PieChart>
              </ResponsiveContainer>
              <div style={{ display:"flex", flexDirection:"column", gap:"5px" }}>
                {statusPieData.map(s => (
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
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>OS / Platform</div>
            <div style={{ padding:"12px" }}>
              <ResponsiveContainer width="100%" height={120}>
                <BarChart data={osBarData} layout="vertical" margin={{ top:0, right:8, left:0, bottom:0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false}/>
                  <XAxis type="number" tick={{ fill:C.txMuted, fontSize:9 }}/>
                  <YAxis type="category" dataKey="name" tick={{ fill:C.txSecondary, fontSize:9 }} width={70}/>
                  <RTooltip content={<ChartTip />}/>
                  <Bar dataKey="count" fill={C.accent} radius={[0,3,3,0]}/>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
            <div style={{ padding:"10px 14px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>Agent Versions</div>
            <div style={{ padding:"12px" }}>
              <ResponsiveContainer width="100%" height={120}>
                <BarChart data={versionBarData} layout="vertical" margin={{ top:0, right:8, left:0, bottom:0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false}/>
                  <XAxis type="number" tick={{ fill:C.txMuted, fontSize:9 }}/>
                  <YAxis type="category" dataKey="name" tick={{ fill:C.txSecondary, fontSize:9 }} width={90}/>
                  <RTooltip content={<ChartTip />}/>
                  <Bar dataKey="count" fill={C.healthy} radius={[0,3,3,0]}/>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {/* Filter bar */}
      <div style={{ display:"flex", gap:"10px", alignItems:"center", flexWrap:"wrap" }}>
        <div style={{ display:"flex", gap:"4px" }}>
          {STATUS_FILTERS.map(s => {
            const col = s==="all" ? C.accent : statusColor(s);
            const active = status===(s==="all"?"":s);
            return (
              <button key={s} onClick={() => { setStatus(s==="all"?"":s); setPage(0); }}
                style={{ padding:"4px 10px", borderRadius:"4px", border:`1px solid ${active?col:C.border}`, background:active?`${col}1a`:"transparent", color:active?col:C.txMuted, fontSize:"11px", fontWeight:active?700:400, cursor:"pointer", fontFamily:"inherit", textTransform:"capitalize" }}>
                {s.replace("_"," ")}
              </button>
            );
          })}
        </div>
        <div style={{ display:"flex", alignItems:"center", gap:"6px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"5px", padding:"5px 10px", flex:1, maxWidth:"300px" }}>
          <Search size={12} style={{ color:C.txMuted }}/>
          <input value={search} onChange={e => setSearch(e.target.value)}
            onKeyDown={e => { if(e.key==="Enter"){setQ(search);setPage(0);} }}
            placeholder="Search name, IP… (Enter)" style={{ background:"transparent", border:"none", outline:"none", fontSize:"12px", color:C.txPrimary, fontFamily:"inherit", width:"100%" }}/>
          {q && <button onClick={() => { setSearch(""); setQ(""); }} style={{ background:"transparent", border:"none", cursor:"pointer", color:C.txMuted, display:"flex", padding:"0" }}><X size={11}/></button>}
        </div>
      </div>

      {error && <div style={{ background:"#EF44441a", border:"1px solid #EF444440", borderRadius:"6px", padding:"10px 14px", fontSize:"12px", color:C.critical }}>{error}</div>}

      {/* Agent Cards */}
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
        {loading ? (
          <div style={{ padding:"16px", display:"flex", flexDirection:"column", gap:"8px" }}>
            {[1,2,3,4,5].map(i => <div key={i} style={{ height:"38px", borderRadius:"4px", background:C.secondary }}/>)}
          </div>
        ) : data.agents.length === 0 ? (
          <div style={{ padding:"64px 24px", textAlign:"center" }}>
            <Monitor size={32} style={{ color:`${C.accent}60`, display:"block", margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px", fontWeight:700, color:C.txPrimary, marginBottom:"6px" }}>No Agents Found</div>
            <div style={{ fontSize:"12px", color:C.txMuted, lineHeight:1.6, maxWidth:"380px", margin:"0 auto" }}>
              No Wazuh agents match the current filter. Install an agent and register it to the manager.
            </div>
          </div>
        ) : (
          <div>
            {data.agents.map((a, i) => {
              const col = statusColor(a.status);
              const isOpen = expanded === a.id;
              const osName = a.os?.name ?? a.os?.platform ?? "—";
              return (
                <div key={a.id} style={{ borderBottom: i < data.agents.length-1 ? `1px solid ${C.border}44` : "none" }}>
                  <div
                    onClick={() => setExpanded(isOpen ? null : a.id)}
                    style={{ display:"grid", gridTemplateColumns:"40px 1fr 120px 110px 160px 90px 32px", alignItems:"center", gap:"8px", padding:"10px 14px", cursor:"pointer", background: i%2!==0?`${C.secondary}44`:"transparent" }}
                    onMouseEnter={e => (e.currentTarget as HTMLDivElement).style.background = C.secondary}
                    onMouseLeave={e => (e.currentTarget as HTMLDivElement).style.background = i%2!==0?`${C.secondary}44`:"transparent"}>
                    <span style={{ fontFamily:"monospace", fontSize:"11px", color:C.accent }}>{a.id}</span>
                    <span style={{ fontWeight:600, fontSize:"12px", color:C.txPrimary }}>{a.name}</span>
                    <span style={{ display:"inline-flex", alignItems:"center", gap:"4px", padding:"2px 8px", borderRadius:"4px", fontSize:"10px", fontWeight:700, background:`${col}1a`, color:col, border:`1px solid ${col}30`, textTransform:"capitalize" }}>
                      {statusIcon(a.status)} {a.status.replace("_"," ")}
                    </span>
                    <span style={{ fontFamily:"monospace", fontSize:"11px", color:C.txSecondary }}>{a.ip ?? a.registerIP ?? "—"}</span>
                    <div>
                      <div style={{ fontSize:"11px", color:C.txPrimary }}>{osName}</div>
                      {a.os?.version && <div style={{ fontSize:"10px", color:C.txMuted }}>{a.os.version}</div>}
                    </div>
                    <span style={{ fontSize:"11px", color:a.status==="active"?C.healthy:C.txMuted }}>{timeAgo(a.lastKeepAlive)}</span>
                    <ChevronDown size={13} style={{ color:C.txMuted, transform: isOpen?"rotate(180deg)":"none", transition:"transform 0.2s" }}/>
                  </div>
                  {isOpen && (
                    <div style={{ background:C.secondary, padding:"12px 18px", display:"grid", gridTemplateColumns:"repeat(3,1fr)", gap:"10px", borderTop:`1px solid ${C.border}` }}>
                      {[
                        ["Agent ID", a.id],
                        ["Agent Version", a.version ?? "—"],
                        ["Registered", a.dateAdd ? new Date(a.dateAdd).toLocaleString() : "—"],
                        ["Last Keep-Alive", a.lastKeepAlive && a.lastKeepAlive!=="9999-12-31T23:59:59+00:00" ? new Date(a.lastKeepAlive).toLocaleString() : "—"],
                        ["OS Arch", a.os?.arch ?? "—"],
                        ["Manager", a.manager ?? "—"],
                        ["Node", a.node_name ?? "—"],
                        ["Groups", (a.group??[]).join(", ") || "—"],
                      ].map(([k,v]) => (
                        <div key={k as string}>
                          <div style={{ fontSize:"10px", color:C.txMuted, fontWeight:600, textTransform:"uppercase", letterSpacing:"0.06em", marginBottom:"2px" }}>{k}</div>
                          <div style={{ fontSize:"11px", color:C.txPrimary, fontFamily: k==="Agent ID"||k==="Agent Version"?"monospace":"inherit", wordBreak:"break-all" }}>{v}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {!loading && data.total > PAGE && (
        <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"2px" }}>
          <span style={{ fontSize:"11px", color:C.txMuted }}>Page {page+1} · {data.total} agents total</span>
          <div style={{ display:"flex", gap:"6px" }}>
            <button onClick={() => setPage(p => Math.max(0,p-1))} disabled={page===0} style={{ display:"flex", alignItems:"center", gap:"4px", padding:"5px 10px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"5px", color:page===0?C.txMuted:C.txPrimary, fontSize:"11px", cursor:page===0?"default":"pointer", fontFamily:"inherit" }}><ChevronLeft size={12}/> Prev</button>
            <button onClick={() => setPage(p => p+1)} disabled={(page+1)*PAGE>=data.total} style={{ display:"flex", alignItems:"center", gap:"4px", padding:"5px 10px", background:C.card, border:`1px solid ${C.border}`, borderRadius:"5px", color:(page+1)*PAGE>=data.total?C.txMuted:C.txPrimary, fontSize:"11px", cursor:(page+1)*PAGE>=data.total?"default":"pointer", fontFamily:"inherit" }}>Next <ChevronRight size={12}/></button>
          </div>
        </div>
      )}
    </div>
  );
}
