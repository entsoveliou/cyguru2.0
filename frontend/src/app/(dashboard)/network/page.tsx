"use client";

import { useEffect, useState, useCallback } from "react";
import { Network, RefreshCw, ChevronLeft, ChevronRight } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };
const PAGE_SIZE = 50;
const NETWORK_GROUPS = ["firewall","web","ids","squid","apache","nginx","iis","syslog","network","suricata","snort"];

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

export default function NetworkPage() {
  const [data, setData]       = useState<AlertsResponse>({ hits:[], total:0 });
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [page, setPage]       = useState(0);

  const load = useCallback(() => {
    setLoading(true); setError("");
    const p = new URLSearchParams({ page: String(page), size: String(PAGE_SIZE) });
    NETWORK_GROUPS.forEach(g => p.append("rule_groups", g));
    api.get<AlertsResponse>(`/wazuh/alerts?${p}`)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [page]);

  useEffect(() => { load(); }, [load]);
  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Network Monitoring</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Firewall, IDS, web and syslog events — {data.total.toLocaleString()} total</p>
        </div>
        <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      <div style={{ display:"flex",gap:"6px",flexWrap:"wrap" }}>
        {["firewall","web","ids","syslog","suricata"].map(g=>(
          <span key={g} style={{ padding:"3px 8px",borderRadius:"4px",background:`${C.accent}18`,color:C.accent,fontSize:"10px",fontFamily:"monospace" }}>{g}</span>
        ))}
        <span style={{ fontSize:"10px",color:C.txMuted,alignSelf:"center" }}>+{NETWORK_GROUPS.length-5} more groups</span>
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        {loading ? (
          <div style={{ padding:"20px 14px",display:"flex",flexDirection:"column",gap:"8px" }}>{[1,2,3,4,5].map(i=><div key={i} style={{ height:"36px",borderRadius:"4px",background:"#182438",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}</div>
        ) : data.hits.length === 0 ? (
          <div style={{ padding:"64px 24px",textAlign:"center" }}>
            <Network size={32} style={{ color:`${C.accent}60`,display:"block",margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>No Network Events</div>
            <div style={{ fontSize:"12px",color:C.txMuted,maxWidth:"360px",margin:"0 auto",lineHeight:1.6 }}>
              No firewall, IDS, or web server alerts received yet. These appear when Wazuh agents are configured with network monitoring.
            </div>
          </div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead><tr><th>Time</th><th>Level</th><th>Rule</th><th>Description</th><th>Agent</th><th>Groups</th></tr></thead>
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
                      <td><div style={{ display:"flex",gap:"4px",flexWrap:"wrap" }}>{(a.rule.groups??[]).filter(g=>NETWORK_GROUPS.includes(g)).slice(0,3).map(g=><span key={g} style={{ fontSize:"9px",padding:"1px 5px",borderRadius:"3px",background:`${C.accent}18`,color:C.accent,fontFamily:"monospace" }}>{g}</span>)}</div></td>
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
          <span style={{ fontSize:"11px",color:C.txMuted }}>Page {page+1} of {totalPages}</span>
          <div style={{ display:"flex",gap:"6px" }}>
            <button onClick={()=>setPage(p=>Math.max(0,p-1))} disabled={page===0} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:page===0?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page===0?"default":"pointer",fontFamily:"inherit" }}><ChevronLeft size={12}/> Prev</button>
            <button onClick={()=>setPage(p=>Math.min(totalPages-1,p+1))} disabled={page>=totalPages-1} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:page>=totalPages-1?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page>=totalPages-1?"default":"pointer",fontFamily:"inherit" }}>Next <ChevronRight size={12}/></button>
          </div>
        </div>
      )}
    </div>
  );
}
