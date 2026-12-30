"use client";

import { useEffect, useState, useCallback } from "react";
import { RefreshCw } from "lucide-react";
import { api } from "@/lib/api";

const C = {
  card:"#131D2D", secondary:"#182438", border:"#243247",
  critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6",
  healthy:"#22C55E", accent:"#3B82F6",
  txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B",
};

type TimeRange = "1h" | "6h" | "24h" | "7d" | "30d";

interface ThreatIntel {
  top_src_ips: Array<{ value: string; count: number }>;
  top_mitre_ids: Array<{ value: string; count: number }>;
  top_targeted_agents: Array<{ value: string; count: number }>;
  severity_breakdown: { critical: number; high: number; medium: number; low: number };
  time_range: string;
}

function BarTable({ rows, maxCount }: { rows: Array<{ value: string; count: number }>; maxCount: number }) {
  if (rows.length === 0) {
    return <div style={{ padding:"24px", textAlign:"center", fontSize:"11px", color:C.txMuted }}>No data for this time range.</div>;
  }
  return (
    <div style={{ display:"flex", flexDirection:"column", gap:"6px", padding:"12px" }}>
      {rows.map(row => (
        <div key={row.value} style={{ display:"flex", alignItems:"center", gap:"10px" }}>
          <div style={{ width:"140px", fontSize:"11px", color:C.txPrimary, fontFamily:"monospace", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }} title={row.value}>
            {row.value}
          </div>
          <div style={{ flex:1, height:"10px", background:C.secondary, borderRadius:"5px", overflow:"hidden" }}>
            <div style={{ height:"100%", width:`${(row.count/maxCount)*100}%`, background:C.accent, borderRadius:"5px" }} />
          </div>
          <div style={{ width:"40px", textAlign:"right", fontSize:"11px", color:C.txSecondary, fontWeight:600 }}>{row.count}</div>
        </div>
      ))}
    </div>
  );
}

export default function ThreatIntelligencePage() {
  const [range, setRange] = useState<TimeRange>("24h");
  const [data, setData] = useState<ThreatIntel | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [rev, setRev] = useState(0);

  const load = useCallback(async (tr: TimeRange) => {
    setLoading(true); setError("");
    try {
      const data = await api.get<ThreatIntel>(`/wazuh/threat-intel?time_range=${tr}`);
      setData(data);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load threat intelligence");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(range); }, [range, rev, load]);

  const sev = data?.severity_breakdown;

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:"14px" }}>
      <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px", fontWeight:800, color:C.txPrimary, margin:0 }}>Threat Intelligence</h1>
          <p style={{ fontSize:"12px", color:C.txMuted, margin:"3px 0 0" }}>
            Derived from your Wazuh alert stream — top IPs, MITRE techniques, targeted agents
          </p>
        </div>
        <div style={{ display:"flex", gap:"6px", alignItems:"center" }}>
          {(["1h","6h","24h","7d","30d"] as TimeRange[]).map(t => (
            <button
              key={t}
              onClick={() => setRange(t)}
              style={{
                padding:"4px 10px", fontSize:"11px", fontWeight:600,
                background: range===t ? C.accent : C.secondary,
                border:`1px solid ${range===t ? C.accent : C.border}`,
                borderRadius:"5px", color: range===t ? "#fff" : C.txMuted,
                cursor:"pointer",
              }}
            >
              {t}
            </button>
          ))}
          <button
            onClick={() => setRev(r => r+1)}
            style={{ padding:"5px 10px", background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"5px", color:C.txPrimary, fontSize:"11px", cursor:"pointer", display:"flex", alignItems:"center", gap:"4px" }}
          >
            <RefreshCw size={11}/> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div style={{ background:`${C.critical}18`, border:`1px solid ${C.critical}30`, borderRadius:"6px", padding:"10px 14px", fontSize:"12px", color:C.critical }}>{error}</div>
      )}

      {/* Severity stat cards */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:"10px" }}>
        {[
          { label:"Critical", key:"critical", color:C.critical },
          { label:"High", key:"high", color:C.high },
          { label:"Medium", key:"medium", color:C.medium },
          { label:"Low", key:"low", color:C.low },
        ].map(({ label, key, color }) => (
          <div key={key} style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"14px 16px" }}>
            <div style={{ fontSize:"10px", color:C.txMuted, marginBottom:"6px", textTransform:"uppercase", letterSpacing:"0.05em" }}>{label}</div>
            {loading ? (
              <div style={{ height:"28px", background:C.secondary, borderRadius:"4px" }} />
            ) : (
              <div style={{ fontSize:"24px", fontWeight:800, color }}>{sev ? sev[key as keyof typeof sev] : 0}</div>
            )}
          </div>
        ))}
      </div>

      {/* Three tables */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(3,1fr)", gap:"12px" }}>
        {[
          { title:"Top Source IPs", rows: data?.top_src_ips ?? [] },
          { title:"Top MITRE Techniques", rows: data?.top_mitre_ids ?? [] },
          { title:"Top Targeted Agents", rows: data?.top_targeted_agents ?? [] },
        ].map(({ title, rows }) => {
          const maxCount = rows.length > 0 ? Math.max(...rows.map(r => r.count)) : 1;
          return (
            <div key={title} style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
              <div style={{ padding:"10px 12px", borderBottom:`1px solid ${C.border}`, fontSize:"12px", fontWeight:700, color:C.txPrimary }}>
                {title}
              </div>
              {loading ? (
                <div style={{ padding:"24px", textAlign:"center", fontSize:"11px", color:C.txMuted }}>Loading…</div>
              ) : (
                <BarTable rows={rows} maxCount={maxCount} />
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
