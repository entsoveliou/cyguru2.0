"use client";

import { useEffect, useState, useCallback, useMemo } from "react";
import { RefreshCw, Pin, PinOff, Search, X } from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  RadarChart, Radar, PolarGrid, PolarAngleAxis, PolarRadiusAxis,
  XAxis, YAxis, CartesianGrid, Tooltip as RTooltip, ResponsiveContainer,
} from "recharts";
import { api } from "@/lib/api";

const C = {
  bg: "#090E18", card: "#131D2D", secondary: "#182438", border: "#243247",
  critical: "#EF4444", high: "#F97316", medium: "#F59E0B", low: "#3B82F6",
  healthy: "#22C55E", accent: "#3B82F6",
  txPrimary: "#E5E7EB", txSecondary: "#94A3B8", txMuted: "#64748B",
};

interface ThreatIntelData {
  top_src_ips: { value: string; count: number }[];
  top_mitre_ids: { value: string; count: number }[];
  top_targeted_agents: { value: string; count: number }[];
  severity_breakdown: { critical: number; high: number; medium: number; low: number };
  timeline: { time: string; critical: number; high: number; medium: number; low: number; total: number }[];
  time_range: string;
}

const PRESETS = ["1h", "6h", "24h", "7d", "30d"];

function usePinned() {
  const [pinned, setPinned] = useState<string[]>(() => {
    if (typeof window === "undefined") return [];
    try { return JSON.parse(localStorage.getItem("ti_pinned") || "[]"); }
    catch { return []; }
  });
  const toggle = (id: string) => setPinned(prev => {
    const next = prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id];
    localStorage.setItem("ti_pinned", JSON.stringify(next));
    return next;
  });
  return { pinned, toggle };
}

const CustomTooltip = ({ active, payload, label }: any) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", padding: "8px 12px", fontSize: "11px" }}>
      <div style={{ color: C.txMuted, marginBottom: "4px" }}>{label}</div>
      {payload.map((p: any, i: number) => (
        <div key={i} style={{ color: p.color || p.fill || C.txPrimary }}>
          {p.name}: <strong>{p.value?.toLocaleString()}</strong>
        </div>
      ))}
    </div>
  );
};

function Skeleton({ height }: { height: number }) {
  return (
    <div style={{ height, background: C.secondary, borderRadius: "4px", animation: "pulse-dot 1.5s ease-in-out infinite" }} />
  );
}

function Panel({ id, title, pinned, onPin, children, fullWidth }: {
  id: string; title: string; pinned: boolean; onPin: () => void;
  children: React.ReactNode; fullWidth?: boolean;
}) {
  return (
    <div style={{
      background: C.card,
      border: `1px solid ${pinned ? C.accent : C.border}`,
      borderRadius: "8px", overflow: "hidden",
      gridColumn: fullWidth ? "1 / -1" : undefined,
    }}>
      <div style={{ padding: "10px 14px", borderBottom: `1px solid ${C.border}`, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span style={{ fontSize: "12px", fontWeight: 700, color: C.txPrimary }}>{title}</span>
        <button onClick={onPin} title={pinned ? "Unpin" : "Pin to top"}
          style={{ background: "transparent", border: `1px solid ${pinned ? C.accent : C.border}`, borderRadius: "4px", padding: "3px 7px", cursor: "pointer", display: "flex", alignItems: "center", gap: "4px", color: pinned ? C.accent : C.txMuted, fontSize: "10px", fontFamily: "inherit" }}>
          {pinned ? <PinOff size={10} /> : <Pin size={10} />} {pinned ? "Unpin" : "Pin"}
        </button>
      </div>
      <div style={{ padding: "12px" }}>{children}</div>
    </div>
  );
}

function formatTick(v: string): string {
  try {
    const d = new Date(v);
    return isNaN(d.getTime()) ? v.slice(0, 10) : d.toLocaleTimeString("en", { hour: "2-digit", minute: "2-digit", hour12: false });
  } catch { return v.slice(0, 10); }
}

export default function ThreatIntelligencePage() {
  const [timeRange, setTimeRange] = useState("24h");
  const [customHours, setCustomHours] = useState("");
  const [data, setData] = useState<ThreatIntelData | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const { pinned, toggle } = usePinned();

  const load = useCallback(() => {
    setLoading(true);
    api.get<ThreatIntelData>(`/wazuh/threat-intel?time_range=${timeRange}`)
      .then(d => setData(d))
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, [timeRange]);

  useEffect(() => { load(); }, [load]);

  const filteredIPs = useMemo(() =>
    (data?.top_src_ips ?? []).filter(r => !search || r.value.includes(search)), [data, search]);
  const filteredMitre = useMemo(() =>
    (data?.top_mitre_ids ?? []).filter(r => !search || r.value.toLowerCase().includes(search.toLowerCase())), [data, search]);
  const filteredAgents = useMemo(() =>
    (data?.top_targeted_agents ?? []).filter(r => !search || r.value.toLowerCase().includes(search.toLowerCase())), [data, search]);

  const sev = data?.severity_breakdown ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const totalSev = sev.critical + sev.high + sev.medium + sev.low;

  const sevDonutData = [
    { name: "Critical", value: sev.critical, color: C.critical },
    { name: "High",     value: sev.high,     color: C.high },
    { name: "Medium",   value: sev.medium,   color: C.medium },
    { name: "Low",      value: sev.low,      color: C.low },
  ];

  const radarData = (data?.top_mitre_ids ?? []).slice(0, 8).map(m => ({
    subject: m.value.length > 10 ? m.value.slice(0, 10) : m.value,
    A: m.count,
  }));

  const kpis = [
    { label: "Total Flagged", value: totalSev,     color: C.accent },
    { label: "Critical",      value: sev.critical, color: C.critical },
    { label: "High",          value: sev.high,     color: C.high },
    { label: "Medium",        value: sev.medium,   color: C.medium },
    { label: "Low",           value: sev.low,      color: C.low },
  ];

  const isCustom = timeRange.endsWith("h") && !["1h", "6h", "24h"].includes(timeRange);

  const commitCustom = () => {
    const n = parseInt(customHours);
    if (n > 0) { setTimeRange(`${n}h`); setCustomHours(""); }
  };

  const panelContent = (id: string) => {
    switch (id) {
      case "timeline": return (
        loading ? <Skeleton height={180} /> : (
          <ResponsiveContainer width="100%" height={180}>
            <AreaChart data={data?.timeline ?? []} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="gCrit" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={C.critical} stopOpacity={0.4} /><stop offset="95%" stopColor={C.critical} stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gHigh2" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={C.high} stopOpacity={0.3} /><stop offset="95%" stopColor={C.high} stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gMed2" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={C.medium} stopOpacity={0.3} /><stop offset="95%" stopColor={C.medium} stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gLow2" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={C.low} stopOpacity={0.3} /><stop offset="95%" stopColor={C.low} stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke={C.border} strokeDasharray="3 3" />
              <XAxis dataKey="time" tick={{ fill: C.txMuted, fontSize: 9 }} tickFormatter={formatTick} />
              <YAxis tick={{ fill: C.txMuted, fontSize: 9 }} />
              <RTooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="critical" stackId="s" stroke={C.critical} fill="url(#gCrit)" strokeWidth={1.5} name="Critical" dot={false} />
              <Area type="monotone" dataKey="high"     stackId="s" stroke={C.high}     fill="url(#gHigh2)" strokeWidth={1.5} name="High"     dot={false} />
              <Area type="monotone" dataKey="medium"   stackId="s" stroke={C.medium}   fill="url(#gMed2)"  strokeWidth={1.5} name="Medium"   dot={false} />
              <Area type="monotone" dataKey="low"      stackId="s" stroke={C.low}      fill="url(#gLow2)"  strokeWidth={1.5} name="Low"      dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        )
      );
      case "src_ips": return (
        loading ? <Skeleton height={200} /> : (
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={filteredIPs} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
              <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
              <YAxis type="category" dataKey="value" width={110} tick={{ fill: C.txSecondary, fontSize: 9 }} />
              <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 9 }} />
              <RTooltip content={<CustomTooltip />} />
              <Bar dataKey="count" fill={C.critical} radius={[0, 3, 3, 0]} name="Hits" />
            </BarChart>
          </ResponsiveContainer>
        )
      );
      case "mitre": return (
        loading ? <Skeleton height={200} /> : (
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={filteredMitre} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
              <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
              <YAxis type="category" dataKey="value" width={80} tick={{ fill: C.txSecondary, fontSize: 9 }} />
              <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 9 }} />
              <RTooltip content={<CustomTooltip />} />
              <Bar dataKey="count" fill="#A78BFA" radius={[0, 3, 3, 0]} name="Hits" />
            </BarChart>
          </ResponsiveContainer>
        )
      );
      case "agents": return (
        loading ? <Skeleton height={200} /> : (
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={filteredAgents} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
              <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
              <YAxis type="category" dataKey="value" width={100} tick={{ fill: C.txSecondary, fontSize: 9 }} />
              <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 9 }} />
              <RTooltip content={<CustomTooltip />} />
              <Bar dataKey="count" fill={C.medium} radius={[0, 3, 3, 0]} name="Alerts" />
            </BarChart>
          </ResponsiveContainer>
        )
      );
      case "radar": return (
        loading ? <Skeleton height={200} /> : (
          radarData.length > 0 ? (
            <ResponsiveContainer width="100%" height={200}>
              <RadarChart data={radarData}>
                <PolarGrid stroke={C.border} />
                <PolarAngleAxis dataKey="subject" tick={{ fill: C.txSecondary, fontSize: 9 }} />
                <PolarRadiusAxis tick={{ fill: C.txMuted, fontSize: 8 }} />
                <Radar name="Count" dataKey="A" stroke="#A78BFA" fill="#A78BFA" fillOpacity={0.3} />
                <RTooltip content={<CustomTooltip />} />
              </RadarChart>
            </ResponsiveContainer>
          ) : (
            <div style={{ height: "200px", display: "flex", alignItems: "center", justifyContent: "center", color: C.txMuted, fontSize: "11px" }}>
              No MITRE data in range
            </div>
          )
        )
      );
      case "donut": return (
        loading ? <Skeleton height={200} /> : (
          <>
            <ResponsiveContainer width="100%" height={150}>
              <PieChart>
                <Pie data={sevDonutData} cx="50%" cy="50%" innerRadius={45} outerRadius={68} paddingAngle={3} dataKey="value">
                  {sevDonutData.map((e, i) => <Cell key={i} fill={e.color} />)}
                </Pie>
                <RTooltip content={<CustomTooltip />} />
              </PieChart>
            </ResponsiveContainer>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", justifyContent: "center" }}>
              {sevDonutData.map(s => {
                const pct = totalSev ? Math.round(s.value / totalSev * 100) : 0;
                return (
                  <div key={s.name} style={{ display: "flex", alignItems: "center", gap: "4px", fontSize: "10px" }}>
                    <div style={{ width: "7px", height: "7px", borderRadius: "50%", background: s.color }} />
                    <span style={{ color: C.txSecondary }}>{s.name}</span>
                    <span style={{ color: s.color, fontFamily: "monospace" }}>{s.value.toLocaleString()}</span>
                    <span style={{ color: C.txMuted }}>({pct}%)</span>
                  </div>
                );
              })}
            </div>
          </>
        )
      );
      default: return null;
    }
  };

  const panelDefs = [
    { id: "timeline", title: "Attack Timeline",         fullWidth: true },
    { id: "src_ips",  title: "Top Source IPs" },
    { id: "mitre",    title: "Top MITRE Techniques" },
    { id: "agents",   title: "Most Targeted Agents" },
    { id: "radar",    title: "MITRE Tactics Radar" },
    { id: "donut",    title: "Severity Distribution" },
  ];

  const timelinePanel = panelDefs.find(p => p.fullWidth)!;
  const trioPanels    = panelDefs.filter(p => !p.fullWidth).slice(0, 3);
  const duoPanels     = panelDefs.filter(p => !p.fullWidth).slice(3);

  return (
    <div style={{ padding: "20px 24px", display: "flex", flexDirection: "column", gap: "14px" }}>

      {/* Header */}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" }}>
        <div>
          <h1 style={{ fontSize: "17px", fontWeight: 800, color: C.txPrimary, margin: 0 }}>Threat Intelligence</h1>
          <p style={{ fontSize: "11px", color: C.txMuted, margin: "3px 0 0" }}>
            Threat indicators · <span style={{ color: C.accent }}>{timeRange}</span> window
          </p>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
          {PRESETS.map(p => (
            <button key={p} onClick={() => { setTimeRange(p); setCustomHours(""); }}
              style={{
                padding: "5px 10px", borderRadius: "4px", fontSize: "11px", cursor: "pointer", fontFamily: "monospace",
                background: timeRange === p ? C.accent : C.secondary,
                border: `1px solid ${timeRange === p ? C.accent : C.border}`,
                color: timeRange === p ? "#fff" : C.txSecondary,
              }}>
              {p}
            </button>
          ))}
          <div style={{ display: "flex", alignItems: "center", gap: "4px" }}>
            <input
              type="number" min="1" max="8760" value={customHours}
              onChange={e => setCustomHours(e.target.value)}
              onBlur={commitCustom}
              onKeyDown={e => { if (e.key === "Enter") commitCustom(); }}
              placeholder="Xh"
              style={{
                width: "55px", padding: "4px 8px", borderRadius: "4px",
                background: C.secondary, border: `1px solid ${isCustom ? C.accent : C.border}`,
                color: C.txPrimary, fontSize: "11px", fontFamily: "monospace", outline: "none",
              }}
            />
            <span style={{ fontSize: "10px", color: C.txMuted }}>custom</span>
          </div>
          <button onClick={load}
            style={{ padding: "5px 8px", borderRadius: "4px", background: C.secondary, border: `1px solid ${C.border}`, cursor: "pointer", color: C.txSecondary, display: "flex", alignItems: "center" }}>
            <RefreshCw size={13} />
          </button>
        </div>
      </div>

      {/* Search bar */}
      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
        <div style={{ flex: 1, position: "relative", maxWidth: "380px" }}>
          <Search size={13} style={{ position: "absolute", left: "9px", top: "50%", transform: "translateY(-50%)", color: C.txMuted, pointerEvents: "none" }} />
          <input
            type="text" value={search} onChange={e => setSearch(e.target.value)}
            placeholder="Filter IPs, MITRE IDs, agents…"
            style={{
              width: "100%", padding: "6px 8px 6px 28px", borderRadius: "4px", background: C.secondary,
              border: `1px solid ${search ? C.accent : C.border}`, color: C.txPrimary, fontSize: "11px",
              outline: "none", boxSizing: "border-box",
            }}
          />
        </div>
        {search && (
          <button onClick={() => setSearch("")}
            style={{ padding: "5px 8px", borderRadius: "4px", background: C.secondary, border: `1px solid ${C.border}`, cursor: "pointer", color: C.txMuted, display: "flex", alignItems: "center", gap: "4px", fontSize: "11px" }}>
            <X size={11} /> Clear
          </button>
        )}
      </div>

      {/* Pinned section */}
      {pinned.length > 0 && (
        <div>
          <div style={{ fontSize: "11px", color: C.txMuted, marginBottom: "8px", display: "flex", alignItems: "center", gap: "6px" }}>
            <Pin size={11} style={{ color: C.accent }} />
            <span style={{ color: C.accent, fontWeight: 600 }}>Pinned</span>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(300px,1fr))", gap: "10px" }}>
            {pinned.map(id => {
              const def = panelDefs.find(p => p.id === id);
              if (!def) return null;
              return (
                <Panel key={`pin-${id}`} id={id} title={def.title} pinned={true} onPin={() => toggle(id)}>
                  {panelContent(id)}
                </Panel>
              );
            })}
          </div>
        </div>
      )}

      {/* KPI cards */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(5,1fr)", gap: "10px" }}>
        {kpis.map(k => (
          <div key={k.label} style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", padding: "14px 16px" }}>
            {loading
              ? <Skeleton height={28} />
              : <div style={{ fontSize: "22px", fontWeight: 800, color: k.color, fontFamily: "monospace" }}>{k.value.toLocaleString()}</div>
            }
            <div style={{ fontSize: "10px", color: C.txMuted, marginTop: "2px" }}>{k.label}</div>
          </div>
        ))}
      </div>

      {/* Timeline (full width) */}
      <Panel id={timelinePanel.id} title={timelinePanel.title}
        pinned={pinned.includes(timelinePanel.id)} onPin={() => toggle(timelinePanel.id)}>
        {panelContent(timelinePanel.id)}
      </Panel>

      {/* Trio: src_ips | mitre | agents */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: "12px" }}>
        {trioPanels.map(p => (
          <Panel key={p.id} id={p.id} title={p.title} pinned={pinned.includes(p.id)} onPin={() => toggle(p.id)}>
            {panelContent(p.id)}
          </Panel>
        ))}
      </div>

      {/* Duo: radar | donut */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
        {duoPanels.map(p => (
          <Panel key={p.id} id={p.id} title={p.title} pinned={pinned.includes(p.id)} onPin={() => toggle(p.id)}>
            {panelContent(p.id)}
          </Panel>
        ))}
      </div>

    </div>
  );
}
