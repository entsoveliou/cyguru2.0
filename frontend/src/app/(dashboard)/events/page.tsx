"use client";

import { useEffect, useState, useCallback } from "react";
import { Activity, RefreshCw, Search, ChevronLeft, ChevronRight } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };
const PAGE_SIZE = 50;
const TIME_OPTS = [
  { label:"1h",  value:"1h" },
  { label:"6h",  value:"6h" },
  { label:"24h", value:"24h" },
  { label:"7d",  value:"7d" },
  { label:"30d", value:"30d" },
  { label:"All", value:"" },
];

interface Alert {
  _id: string;
  "@timestamp": string;
  rule: { id: string; level: number; description: string; groups?: string[] };
  agent: { id: string; name: string; ip?: string };
  location?: string;
}
interface AlertsResponse { hits: Alert[]; total: number; }

function levelColor(l: number) { return l >= 13 ? C.critical : l >= 10 ? C.high : l >= 7 ? C.medium : C.low; }
function levelLabel(l: number) { return l >= 13 ? "Critical" : l >= 10 ? "High" : l >= 7 ? "Medium" : "Low"; }

type Sev = "all"|"critical"|"high"|"medium"|"low";
const SEV_MIN: Record<Sev, number> = { all:0, critical:13, high:10, medium:7, low:1 };

export default function EventsPage() {
  const [data, setData]           = useState<AlertsResponse>({ hits:[], total:0 });
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [page, setPage]           = useState(0);
  const [sev, setSev]             = useState<Sev>("all");
  const [search, setSearch]       = useState("");
  const [q, setQ]                 = useState("");
  const [timeRange, setTimeRange] = useState("1h");

  const load = useCallback(() => {
    setLoading(true); setError("");
    const p = new URLSearchParams({ page: String(page), size: String(PAGE_SIZE) });
    if (sev !== "all") p.set("level_min", String(SEV_MIN[sev]));
    if (q) p.set("search", q);
    if (timeRange) p.set("time_range", timeRange);
    api.get<AlertsResponse>(`/wazuh/alerts?${p}`)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [page, sev, q, timeRange]);

  useEffect(() => { load(); }, [load]);
  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexWrap:"wrap",gap:"10px" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Security Events</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Real-time alert stream — {data.total.toLocaleString()} total</p>
        </div>
        <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      <div style={{ display:"flex",gap:"8px",flexWrap:"wrap",alignItems:"center" }}>
        <div style={{ display:"flex",gap:"4px" }}>
          {TIME_OPTS.map(t => (
            <button key={t.value} onClick={()=>{ setTimeRange(t.value); setPage(0); }}
              style={{ padding:"4px 10px",borderRadius:"4px",border:`1px solid ${timeRange===t.value?C.accent:C.border}`,background:timeRange===t.value?`${C.accent}1a`:"transparent",color:timeRange===t.value?C.accent:C.txMuted,fontSize:"11px",fontWeight:timeRange===t.value?700:400,cursor:"pointer",fontFamily:"inherit" }}>
              {t.label}
            </button>
          ))}
        </div>
        {(["all","critical","high","medium","low"] as Sev[]).map(s => (
          <button key={s} onClick={()=>{ setSev(s); setPage(0); }}
            style={{ padding:"5px 12px",borderRadius:"5px",border:`1px solid ${sev===s?levelColor(SEV_MIN[s]||1):C.border}`,background:sev===s?`${levelColor(SEV_MIN[s]||1)}1a`:"transparent",color:sev===s?levelColor(SEV_MIN[s]||1):C.txMuted,fontSize:"11px",fontWeight:sev===s?700:400,cursor:"pointer",fontFamily:"inherit",textTransform:"capitalize" }}>{s}</button>
        ))}
        <div style={{ flex:1,minWidth:"180px",display:"flex",alignItems:"center",gap:"6px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"5px",padding:"5px 10px" }}>
          <Search size={12} style={{ color:C.txMuted,flexShrink:0 }}/>
          <input value={search} onChange={e=>setSearch(e.target.value)}
            onKeyDown={e=>{ if(e.key==="Enter"){ setQ(search); setPage(0); } }}
            placeholder="Search rules, agents… (Enter)" style={{ background:"transparent",border:"none",outline:"none",fontSize:"12px",color:C.txPrimary,fontFamily:"inherit",width:"100%" }}/>
        </div>
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        {loading ? (
          <div style={{ padding:"20px 14px",display:"flex",flexDirection:"column",gap:"8px" }}>{[1,2,3,4,5].map(i=><div key={i} style={{ height:"36px",borderRadius:"4px",background:"#182438",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}</div>
        ) : data.hits.length === 0 ? (
          <div style={{ padding:"64px 24px",textAlign:"center" }}>
            <Activity size={32} style={{ color:`${C.accent}60`,display:"block",margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>No Events Found</div>
            <div style={{ fontSize:"12px",color:C.txMuted,maxWidth:"360px",margin:"0 auto",lineHeight:1.6 }}>
              {q||sev!=="all" ? "No events match the current filters." : "No Wazuh alerts received yet. Deploy agents to your endpoints."}
            </div>
          </div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead><tr><th>Time</th><th>Level</th><th>Rule</th><th>Description</th><th>Agent</th><th>Location</th></tr></thead>
              <tbody>
                {data.hits.map(a => {
                  const col = levelColor(a.rule.level);
                  return (
                    <tr key={a._id}>
                      <td><span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted,whiteSpace:"nowrap" }}>{new Date(a["@timestamp"]).toLocaleString()}</span></td>
                      <td><span style={{ display:"inline-flex",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:`${col}1a`,color:col,border:`1px solid ${col}30`,whiteSpace:"nowrap" }}>{a.rule.level} · {levelLabel(a.rule.level)}</span></td>
                      <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.accent }}>{a.rule.id}</span></td>
                      <td><span style={{ fontSize:"11px",color:C.txSecondary }}>{a.rule.description}</span></td>
                      <td><div><div style={{ fontSize:"11px",fontWeight:600,color:C.txPrimary }}>{a.agent.name}</div>{a.agent.ip&&<div style={{ fontSize:"10px",color:C.txMuted,fontFamily:"monospace" }}>{a.agent.ip}</div>}</div></td>
                      <td><span style={{ fontSize:"10px",color:C.txMuted }}>{a.location??"—"}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {!loading && data.total > PAGE_SIZE && (
        <div style={{ display:"flex",alignItems:"center",justifyContent:"space-between",padding:"4px 2px" }}>
          <span style={{ fontSize:"11px",color:C.txMuted }}>Page {page+1} of {totalPages} — {data.total.toLocaleString()} events</span>
          <div style={{ display:"flex",gap:"6px" }}>
            <button onClick={()=>setPage(p=>Math.max(0,p-1))} disabled={page===0} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:page===0?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page===0?"default":"pointer",fontFamily:"inherit" }}><ChevronLeft size={12}/> Prev</button>
            <button onClick={()=>setPage(p=>Math.min(totalPages-1,p+1))} disabled={page>=totalPages-1} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:page>=totalPages-1?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page>=totalPages-1?"default":"pointer",fontFamily:"inherit" }}>Next <ChevronRight size={12}/></button>
          </div>
        </div>
      )}
    </div>
  );
}
