"use client";
import { useEffect, useState, useCallback } from "react";
import { Monitor, RefreshCw, Search, X, ChevronLeft, ChevronRight, Wifi, WifiOff, Clock, HelpCircle } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface WazuhAgent {
  id: string; name: string; ip?: string; registerIP?: string;
  status: "active"|"disconnected"|"never_connected"|"pending";
  os?: { name?: string; platform?: string; version?: string; arch?: string };
  version?: string; lastKeepAlive?: string; dateAdd?: string;
  group?: string[]; manager?: string; node_name?: string;
}
interface AgentsResp { agents: WazuhAgent[]; total: number; error?: string; }

function statusColor(s: string) {
  if (s === "active") return C.healthy;
  if (s === "disconnected") return C.critical;
  if (s === "pending") return C.medium;
  return C.txMuted;
}
function statusIcon(s: string) {
  if (s === "active") return <Wifi size={11}/>;
  if (s === "disconnected") return <WifiOff size={11}/>;
  if (s === "pending") return <Clock size={11}/>;
  return <HelpCircle size={11}/>;
}
function timeAgo(ts?: string) {
  if (!ts || ts === "9999-12-31T23:59:59+00:00") return "—";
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

export default function EndpointsPage() {
  const [data, setData]       = useState<AgentsResp>({ agents:[], total:0 });
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [status, setStatus]   = useState("");
  const [search, setSearch]   = useState("");
  const [q, setQ]             = useState("");
  const [page, setPage]       = useState(0);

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
    if (a.status === "active") counts.active++;
    else if (a.status === "disconnected") counts.disconnected++;
    else if (a.status === "pending") counts.pending++;
    else counts.never++;
  });

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"12px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexWrap:"wrap",gap:"10px" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Endpoint Security</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Live Wazuh agents — {data.total} total</p>
        </div>
        <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      <div style={{ display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"10px" }}>
        {[
          { label:"Active",          value:loading?"…":counts.active,       color:C.healthy },
          { label:"Disconnected",    value:loading?"…":counts.disconnected,  color:C.critical },
          { label:"Pending",         value:loading?"…":counts.pending,       color:C.medium },
          { label:"Never Connected", value:loading?"…":counts.never,         color:C.txMuted },
        ].map(s=>(
          <div key={s.label} style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"12px 16px" }}>
            <div style={{ fontSize:"22px",fontWeight:800,color:s.color,fontFamily:"monospace" }}>{s.value}</div>
            <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"2px" }}>{s.label}</div>
          </div>
        ))}
      </div>

      <div style={{ display:"flex",gap:"10px",alignItems:"center",flexWrap:"wrap" }}>
        <div style={{ display:"flex",gap:"4px" }}>
          {STATUS_FILTERS.map(s=>{
            const col = s==="all"?C.accent:statusColor(s);
            const active = status===(s==="all"?"":s);
            return (
              <button key={s} onClick={()=>{setStatus(s==="all"?"":s);setPage(0);}}
                style={{ padding:"4px 10px",borderRadius:"4px",border:`1px solid ${active?col:C.border}`,background:active?`${col}1a`:"transparent",color:active?col:C.txMuted,fontSize:"11px",fontWeight:active?700:400,cursor:"pointer",fontFamily:"inherit",textTransform:"capitalize" }}>
                {s.replace("_"," ")}
              </button>
            );
          })}
        </div>
        <div style={{ display:"flex",alignItems:"center",gap:"6px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",padding:"5px 10px",flex:1,maxWidth:"300px" }}>
          <Search size={12} style={{ color:C.txMuted }}/>
          <input value={search} onChange={e=>setSearch(e.target.value)}
            onKeyDown={e=>{ if(e.key==="Enter"){setQ(search);setPage(0);} }}
            placeholder="Search name, IP… (Enter)" style={{ background:"transparent",border:"none",outline:"none",fontSize:"12px",color:C.txPrimary,fontFamily:"inherit",width:"100%" }}/>
          {q && <button onClick={()=>{setSearch("");setQ("");}} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted,display:"flex",padding:0 }}><X size={11}/></button>}
        </div>
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",overflow:"hidden" }}>
        {loading ? (
          <div style={{ padding:"16px",display:"flex",flexDirection:"column",gap:"8px" }}>
            {[1,2,3,4,5].map(i=><div key={i} style={{ height:"38px",borderRadius:"4px",background:C.secondary,animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}
          </div>
        ) : data.agents.length === 0 ? (
          <div style={{ padding:"64px 24px",textAlign:"center" }}>
            <Monitor size={32} style={{ color:`${C.accent}60`,display:"block",margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>No Agents Found</div>
            <div style={{ fontSize:"12px",color:C.txMuted,lineHeight:1.6,maxWidth:"380px",margin:"0 auto" }}>
              No Wazuh agents match the current filter. Install an agent and register it to the manager.
            </div>
          </div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Name</th>
                  <th>Status</th>
                  <th>IP</th>
                  <th>OS</th>
                  <th>Version</th>
                  <th>Groups</th>
                  <th>Last Seen</th>
                  <th>Registered</th>
                </tr>
              </thead>
              <tbody>
                {data.agents.map(a => {
                  const col = statusColor(a.status);
                  const osName = a.os?.name ?? a.os?.platform ?? "—";
                  return (
                    <tr key={a.id}>
                      <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.accent }}>{a.id}</span></td>
                      <td><span style={{ fontWeight:600,fontSize:"12px",color:C.txPrimary }}>{a.name}</span></td>
                      <td>
                        <span style={{ display:"inline-flex",alignItems:"center",gap:"4px",padding:"2px 8px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:`${col}1a`,color:col,border:`1px solid ${col}30`,textTransform:"capitalize" }}>
                          {statusIcon(a.status)} {a.status.replace("_"," ")}
                        </span>
                      </td>
                      <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.txSecondary }}>{a.ip ?? a.registerIP ?? "—"}</span></td>
                      <td>
                        <div>
                          <div style={{ fontSize:"11px",color:C.txPrimary }}>{osName}</div>
                          {a.os?.version && <div style={{ fontSize:"10px",color:C.txMuted }}>{a.os.version}</div>}
                        </div>
                      </td>
                      <td><span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted }}>{a.version ?? "—"}</span></td>
                      <td>
                        <div style={{ display:"flex",gap:"3px",flexWrap:"wrap" }}>
                          {(a.group??[]).map(g=><span key={g} style={{ fontSize:"9px",padding:"1px 5px",borderRadius:"3px",background:`${C.accent}18`,color:C.accent,fontFamily:"monospace" }}>{g}</span>)}
                        </div>
                      </td>
                      <td><span style={{ fontSize:"11px",color:a.status==="active"?C.healthy:C.txMuted }}>{timeAgo(a.lastKeepAlive)}</span></td>
                      <td><span style={{ fontSize:"10px",color:C.txMuted }}>{a.dateAdd ? new Date(a.dateAdd).toLocaleDateString() : "—"}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {!loading && data.total > PAGE && (
        <div style={{ display:"flex",alignItems:"center",justifyContent:"space-between",padding:"2px" }}>
          <span style={{ fontSize:"11px",color:C.txMuted }}>Page {page+1} · {data.total} agents total</span>
          <div style={{ display:"flex",gap:"6px" }}>
            <button onClick={()=>setPage(p=>Math.max(0,p-1))} disabled={page===0} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:page===0?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page===0?"default":"pointer",fontFamily:"inherit" }}><ChevronLeft size={12}/> Prev</button>
            <button onClick={()=>setPage(p=>p+1)} disabled={(page+1)*PAGE>=data.total} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:(page+1)*PAGE>=data.total?C.txMuted:C.txPrimary,fontSize:"11px",cursor:(page+1)*PAGE>=data.total?"default":"pointer",fontFamily:"inherit" }}>Next <ChevronRight size={12}/></button>
          </div>
        </div>
      )}
    </div>
  );
}
