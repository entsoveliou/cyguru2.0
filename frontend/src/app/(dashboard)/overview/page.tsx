"use client";

import { useEffect, useState } from "react";
import { Building2, Users, Server, AlertTriangle, ShieldAlert, Activity, TrendingUp, Wifi } from "lucide-react";
import Link from "next/link";
import { api } from "@/lib/api";
import { useAuthStore } from "@/store/auth";

const C = { bg:"#090E18",card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface PlatformStats { organizations: number; users: number; agents: number; }
interface WazuhSummary { total: number; critical: number; high: number; medium: number; low: number; connected: boolean; }

function Skeleton() {
  return <div style={{ height:"28px",borderRadius:"4px",background:"#182438",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>;
}

function KpiCard({ label, value, icon, color, loading, href }: { label:string; value:number|string; icon:React.ReactNode; color:string; loading:boolean; href?:string }) {
  const inner = (
    <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"16px",display:"flex",alignItems:"center",gap:"12px",textDecoration:"none" }}>
      <div style={{ width:"38px",height:"38px",borderRadius:"8px",background:`${color}18`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>{icon}</div>
      <div style={{ flex:1,minWidth:0 }}>
        {loading ? <Skeleton/> : <div style={{ fontSize:"24px",fontWeight:800,color,fontFamily:"monospace" }}>{value}</div>}
        <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"2px" }}>{label}</div>
      </div>
    </div>
  );
  return href ? <Link href={href} style={{ textDecoration:"none" }}>{inner}</Link> : inner;
}

export default function OverviewPage() {
  const { user } = useAuthStore();
  const [stats, setStats]       = useState<PlatformStats|null>(null);
  const [summary, setSummary]   = useState<WazuhSummary|null>(null);
  const [loading, setLoading]   = useState(true);
  const [wLoading, setWLoading] = useState(true);

  useEffect(() => {
    if (!user) return;
    if (user.role === "SUPER_ADMIN") {
      api.get<PlatformStats>("/admin/stats")
        .then(s => setStats(s))
        .catch(() => {})
        .finally(() => setLoading(false));
    } else {
      api.get<{ id:string }[]>("/agents/")
        .then(agents => setStats({ organizations: 1, users: 0, agents: agents.length }))
        .catch(() => setStats({ organizations: 1, users: 0, agents: 0 }))
        .finally(() => setLoading(false));
    }
    api.get<WazuhSummary>("/wazuh/summary?time_range=24h")
      .then(s => setSummary(s))
      .catch(() => setSummary(null))
      .finally(() => setWLoading(false));
  }, [user]);

  const alertRows = summary?.connected ? [
    { label:"Critical", value:summary.critical, color:C.critical, href:"/incidents" },
    { label:"High",     value:summary.high,     color:C.high,     href:"/incidents" },
    { label:"Medium",   value:summary.medium,   color:C.medium,   href:"/events" },
    { label:"Low",      value:summary.low,      color:C.low,      href:"/events" },
  ] : null;

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      <div>
        <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Security Overview</h1>
        <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Last 24 hours — real-time security posture</p>
      </div>

      {/* Platform KPIs */}
      <div style={{ display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:"10px" }}>
        <KpiCard label="Organizations"    value={stats?.organizations ?? 0} icon={<Building2 size={18} style={{ color:C.accent }}/>}  color={C.accent}  loading={loading} href="/organizations"/>
        <KpiCard label="Users"            value={stats?.users ?? 0}         icon={<Users size={18} style={{ color:C.healthy }}/>}       color={C.healthy} loading={loading} href="/users"/>
        <KpiCard label="Monitored Agents" value={stats?.agents ?? 0}        icon={<Server size={18} style={{ color:C.medium }}/>}       color={C.medium}  loading={loading} href="/endpoints"/>
      </div>

      {/* Wazuh alert summary */}
      {summary?.connected ? (
        <>
          <div style={{ display:"flex",alignItems:"center",gap:"8px" }}>
            <div style={{ width:"7px",height:"7px",borderRadius:"50%",background:C.healthy }}/>
            <span style={{ fontSize:"11px",color:C.txMuted }}>Wazuh connected — {summary.total.toLocaleString()} total alerts</span>
          </div>
          <div style={{ display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"10px" }}>
            {alertRows!.map(r => (
              <Link key={r.label} href={r.href} style={{ textDecoration:"none" }}>
                <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"14px 16px" }}>
                  <div style={{ fontSize:"22px",fontWeight:800,color:r.color,fontFamily:"monospace" }}>{wLoading?"…":r.value.toLocaleString()}</div>
                  <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"2px" }}>{r.label} Alerts</div>
                </div>
              </Link>
            ))}
          </div>
        </>
      ) : (
        <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"36px 24px",display:"flex",flexDirection:"column",alignItems:"center",gap:"12px",textAlign:"center" }}>
          <div style={{ width:"40px",height:"40px",borderRadius:"10px",background:`${C.accent}1a`,border:`1px solid ${C.accent}25`,display:"flex",alignItems:"center",justifyContent:"center" }}>
            <Wifi size={18} style={{ color:C.accent }}/>
          </div>
          <div>
            <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"5px" }}>No Wazuh Data Yet</div>
            <div style={{ fontSize:"11px",color:C.txMuted,maxWidth:"340px",lineHeight:1.6 }}>
              Event volume, threat detection, and incident data will populate once a Wazuh manager is connected and agents begin reporting.
            </div>
          </div>
          <Link href="/organizations" style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 14px",background:C.accent,borderRadius:"6px",color:"#fff",fontSize:"11px",fontWeight:600,textDecoration:"none" }}>
            Connect Wazuh
          </Link>
        </div>
      )}

      {/* Quick nav row */}
      {summary?.connected && (
        <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr 1fr",gap:"10px" }}>
          {[
            { href:"/events",          icon:<Activity size={15}/>,     label:"Security Events",     sub:"Real-time event stream" },
            { href:"/incidents",       icon:<ShieldAlert size={15}/>,  label:"Incidents",           sub:"High & critical alerts" },
            { href:"/vulnerabilities", icon:<AlertTriangle size={15}/>,label:"Vulnerabilities",     sub:"CVE tracking" },
          ].map(nav => (
            <Link key={nav.href} href={nav.href} style={{ textDecoration:"none" }}>
              <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"14px 16px",display:"flex",alignItems:"center",gap:"10px",cursor:"pointer" }}>
                <div style={{ color:C.accent }}>{nav.icon}</div>
                <div>
                  <div style={{ fontSize:"12px",fontWeight:600,color:C.txPrimary }}>{nav.label}</div>
                  <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"1px" }}>{nav.sub}</div>
                </div>
              </div>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
