"use client";

import { useEffect, useState } from "react";
import { BarChart3, RefreshCw, TrendingUp, Shield, Zap } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface LevelBucket  { level: number; count: number; }
interface RuleBucket   { rule_id: string; count: number; description: string; }
interface AgentBucket  { name: string; count: number; }
interface DayBucket    { date: string; count: number; }
interface StatsResponse {
  total: number;
  by_level: LevelBucket[];
  top_rules: RuleBucket[];
  top_agents: AgentBucket[];
  by_day: DayBucket[];
}

function levelColor(l: number) { return l >= 13 ? C.critical : l >= 10 ? C.high : l >= 7 ? C.medium : C.low; }
function levelLabel(l: number) { return l >= 13 ? "Critical" : l >= 10 ? "High" : l >= 7 ? "Medium" : "Low"; }

function Bar({ value, max, color }: { value: number; max: number; color: string }) {
  const pct = max > 0 ? Math.round((value / max) * 100) : 0;
  return (
    <div style={{ display:"flex",alignItems:"center",gap:"8px" }}>
      <div style={{ flex:1,height:"6px",borderRadius:"3px",background:"#182438",overflow:"hidden" }}>
        <div style={{ width:`${pct}%`,height:"100%",borderRadius:"3px",background:color,transition:"width 0.4s ease" }}/>
      </div>
      <span style={{ fontSize:"11px",fontFamily:"monospace",color:C.txMuted,minWidth:"40px",textAlign:"right" }}>{value.toLocaleString()}</span>
    </div>
  );
}

export default function SecurityAnalyticsPage() {
  const [stats, setStats]   = useState<StatsResponse|null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  function load() {
    setLoading(true); setError("");
    api.get<StatsResponse>("/wazuh/alerts/stats")
      .then(d => { setStats(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }
  useEffect(() => { load(); }, []);

  const critical = stats?.by_level.filter(b=>b.level>=13).reduce((s,b)=>s+b.count,0) ?? 0;
  const high     = stats?.by_level.filter(b=>b.level>=10&&b.level<=12).reduce((s,b)=>s+b.count,0) ?? 0;
  const medium   = stats?.by_level.filter(b=>b.level>=7&&b.level<=9).reduce((s,b)=>s+b.count,0) ?? 0;
  const low      = stats?.by_level.filter(b=>b.level<=6).reduce((s,b)=>s+b.count,0) ?? 0;
  const sevTotal = critical + high + medium + low;

  const maxRuleCount  = Math.max(1, ...(stats?.top_rules.map(r=>r.count)??[1]));
  const maxAgentCount = Math.max(1, ...(stats?.top_agents.map(a=>a.count)??[1]));
  const maxDay        = Math.max(1, ...(stats?.by_day.map(d=>d.count)??[1]));

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Security Analytics</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Threat trends, attack patterns, and risk intelligence</p>
        </div>
        <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      {/* KPI row */}
      <div style={{ display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"10px" }}>
        {[
          { label:"Total Alerts",  value:stats?.total??0,  color:C.accent,  icon:<BarChart3 size={16} style={{ color:C.accent }}/> },
          { label:"Critical",      value:critical,          color:C.critical,icon:<Shield size={16} style={{ color:C.critical }}/> },
          { label:"High",          value:high,              color:C.high,    icon:<Zap size={16} style={{ color:C.high }}/> },
          { label:"Medium",        value:medium,            color:C.medium,  icon:<TrendingUp size={16} style={{ color:C.medium }}/> },
        ].map(s=>(
          <div key={s.label} style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"14px 16px",display:"flex",alignItems:"center",gap:"10px" }}>
            <div style={{ width:"32px",height:"32px",borderRadius:"7px",background:`${s.color}18`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>{s.icon}</div>
            <div>
              <div style={{ fontSize:"20px",fontWeight:800,color:s.color,fontFamily:"monospace" }}>{loading?"…":s.value.toLocaleString()}</div>
              <div style={{ fontSize:"10px",color:C.txMuted }}>{s.label}</div>
            </div>
          </div>
        ))}
      </div>

      <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"12px" }}>
        {/* Severity distribution */}
        <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"16px" }}>
          <div style={{ fontSize:"12px",fontWeight:700,color:C.txPrimary,marginBottom:"14px" }}>Severity Distribution</div>
          {loading ? <div style={{ height:"80px",background:"#182438",borderRadius:"4px",animation:"pulse-dot 1.5s ease-in-out infinite" }}/> : (
            <div style={{ display:"flex",flexDirection:"column",gap:"10px" }}>
              {[{ label:"Critical", value:critical, color:C.critical },{ label:"High", value:high, color:C.high },{ label:"Medium", value:medium, color:C.medium },{ label:"Low", value:low, color:C.low }].map(r=>(
                <div key={r.label}>
                  <div style={{ display:"flex",justifyContent:"space-between",marginBottom:"4px" }}>
                    <span style={{ fontSize:"10px",color:r.color,fontWeight:600 }}>{r.label}</span>
                    <span style={{ fontSize:"10px",color:C.txMuted }}>{sevTotal>0?Math.round(r.value/sevTotal*100):0}%</span>
                  </div>
                  <Bar value={r.value} max={Math.max(1,critical,high,medium,low)} color={r.color}/>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 7-day trend */}
        <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"16px" }}>
          <div style={{ fontSize:"12px",fontWeight:700,color:C.txPrimary,marginBottom:"14px" }}>7-Day Alert Volume</div>
          {loading ? <div style={{ height:"80px",background:"#182438",borderRadius:"4px",animation:"pulse-dot 1.5s ease-in-out infinite" }}/> : (
            <div style={{ display:"flex",flexDirection:"column",gap:"6px" }}>
              {(stats?.by_day??[]).map(d=>(
                <div key={d.date} style={{ display:"flex",alignItems:"center",gap:"8px" }}>
                  <span style={{ fontSize:"10px",color:C.txMuted,minWidth:"68px",fontFamily:"monospace" }}>{d.date}</span>
                  <Bar value={d.count} max={maxDay} color={C.accent}/>
                </div>
              ))}
              {!stats?.by_day.length && <div style={{ fontSize:"12px",color:C.txMuted,textAlign:"center",padding:"20px 0" }}>No data yet</div>}
            </div>
          )}
        </div>
      </div>

      <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"12px" }}>
        {/* Top rules */}
        <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
          <div style={{ padding:"12px 14px",borderBottom:`1px solid ${C.border}`,fontSize:"12px",fontWeight:700,color:C.txPrimary }}>Top 10 Rules</div>
          {loading ? <div style={{ padding:"16px",display:"flex",flexDirection:"column",gap:"6px" }}>{[1,2,3].map(i=><div key={i} style={{ height:"24px",background:"#182438",borderRadius:"4px",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}</div> : (
            <div style={{ padding:"10px 14px",display:"flex",flexDirection:"column",gap:"8px" }}>
              {!stats?.top_rules.length && <div style={{ fontSize:"12px",color:C.txMuted,textAlign:"center",padding:"16px 0" }}>No data yet</div>}
              {(stats?.top_rules??[]).map(r=>(
                <div key={r.rule_id}>
                  <div style={{ display:"flex",justifyContent:"space-between",marginBottom:"3px" }}>
                    <span style={{ fontSize:"10px",color:C.txSecondary,flex:1,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",marginRight:"8px" }}>{r.description}</span>
                    <span style={{ fontSize:"10px",fontFamily:"monospace",color:C.accent,flexShrink:0 }}>{r.rule_id}</span>
                  </div>
                  <Bar value={r.count} max={maxRuleCount} color={C.accent}/>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Top agents */}
        <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
          <div style={{ padding:"12px 14px",borderBottom:`1px solid ${C.border}`,fontSize:"12px",fontWeight:700,color:C.txPrimary }}>Top 10 Agents by Alert Volume</div>
          {loading ? <div style={{ padding:"16px",display:"flex",flexDirection:"column",gap:"6px" }}>{[1,2,3].map(i=><div key={i} style={{ height:"24px",background:"#182438",borderRadius:"4px",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}</div> : (
            <div style={{ padding:"10px 14px",display:"flex",flexDirection:"column",gap:"8px" }}>
              {!stats?.top_agents.length && <div style={{ fontSize:"12px",color:C.txMuted,textAlign:"center",padding:"16px 0" }}>No data yet</div>}
              {(stats?.top_agents??[]).map(a=>(
                <div key={a.name}>
                  <div style={{ fontSize:"10px",color:C.txSecondary,marginBottom:"3px" }}>{a.name}</div>
                  <Bar value={a.count} max={maxAgentCount} color={C.medium}/>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
