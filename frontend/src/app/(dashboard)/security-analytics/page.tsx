"use client";

import { useEffect, useState, useCallback } from "react";
import { BarChart3, RefreshCw } from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip as RTooltip, ResponsiveContainer,
} from "recharts";
import { api } from "@/lib/api";

const C = {
  bg: "#090E18", card: "#131D2D", secondary: "#182438", border: "#243247",
  critical: "#EF4444", high: "#F97316", medium: "#F59E0B", low: "#3B82F6",
  healthy: "#22C55E", accent: "#3B82F6",
  txPrimary: "#E5E7EB", txSecondary: "#94A3B8", txMuted: "#64748B",
};

interface AlertsStats {
  by_level: { level: number; count: number }[];
  top_rules: { rule_id: string; count: number; description: string }[];
  top_agents: { name: string; count: number }[];
  by_day: { date: string; count: number }[];
  by_hour: { time: string; count: number }[];
  top_rule_groups: { group: string; count: number }[];
  total: number;
}

const PRESETS = ["1h", "6h", "24h", "7d", "30d"];

function CardShell({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", overflow: "hidden" }}>
      <div style={{ padding: "10px 14px", borderBottom: `1px solid ${C.border}` }}>
        <span style={{ fontSize: "12px", fontWeight: 700, color: C.txPrimary }}>{title}</span>
      </div>
      <div style={{ padding: "12px" }}>{children}</div>
    </div>
  );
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

function formatTick(v: string, timeRange: string): string {
  try {
    const d = new Date(v);
    if (isNaN(d.getTime())) return v.slice(0, 10);
    const isLong = timeRange === "7d" || timeRange === "30d" ||
      (timeRange.endsWith("d") && parseInt(timeRange) >= 2);
    return isLong
      ? d.toLocaleDateString("en", { month: "short", day: "numeric" })
      : d.toLocaleTimeString("en", { hour: "2-digit", minute: "2-digit", hour12: false });
  } catch {
    return v.slice(0, 10);
  }
}

export default function SecurityAnalyticsPage() {
  const [timeRange, setTimeRange] = useState("24h");
  const [customHours, setCustomHours] = useState("");
  const [stats, setStats] = useState<AlertsStats | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(() => {
    setLoading(true);
    api.get<AlertsStats>(`/wazuh/alerts/stats?time_range=${timeRange}`)
      .then(s => setStats(s))
      .catch(() => setStats(null))
      .finally(() => setLoading(false));
  }, [timeRange]);

  useEffect(() => { load(); }, [load]);

  const sevMap: Record<number, number> = {};
  (stats?.by_level ?? []).forEach(b => { sevMap[b.level] = b.count; });
  const critical = Object.entries(sevMap).filter(([k]) => +k >= 13).reduce((s, [, v]) => s + v, 0);
  const high     = Object.entries(sevMap).filter(([k]) => +k >= 10 && +k <= 12).reduce((s, [, v]) => s + v, 0);
  const medium   = Object.entries(sevMap).filter(([k]) => +k >= 7 && +k <= 9).reduce((s, [, v]) => s + v, 0);
  const low      = Object.entries(sevMap).filter(([k]) => +k <= 6).reduce((s, [, v]) => s + v, 0);

  const severityData = [
    { name: "Critical", value: critical, color: C.critical },
    { name: "High",     value: high,     color: C.high },
    { name: "Medium",   value: medium,   color: C.medium },
    { name: "Low",      value: low,      color: C.low },
  ];

  const kpis = [
    { label: "Total Alerts", value: stats?.total ?? 0, color: C.accent },
    { label: "Critical",     value: critical,           color: C.critical },
    { label: "High",         value: high,               color: C.high },
    { label: "Medium",       value: medium,             color: C.medium },
    { label: "Low",          value: low,                color: C.low },
  ];

  const topRulesData = (stats?.top_rules ?? []).map(r => ({
    value: r.description.length > 30 ? r.description.slice(0, 30) + "…" : r.description,
    count: r.count,
  }));

  const topAgentsData = (stats?.top_agents ?? []).map(a => ({
    value: a.name.length > 22 ? a.name.slice(0, 22) + "…" : a.name,
    count: a.count,
  }));

  const ruleGroupsData = (stats?.top_rule_groups ?? []).map(g => ({
    value: g.group.length > 22 ? g.group.slice(0, 22) + "…" : g.group,
    count: g.count,
  }));

  const volumeData: { time: string; count: number }[] = stats?.by_hour ?? [];

  const isCustom = timeRange.endsWith("h") && !["1h", "6h", "24h"].includes(timeRange);

  const commitCustom = () => {
    const n = parseInt(customHours);
    if (n > 0) { setTimeRange(`${n}h`); setCustomHours(""); }
  };

  return (
    <div style={{ padding: "20px 24px", display: "flex", flexDirection: "column", gap: "14px" }}>

      {/* Header */}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" }}>
        <div>
          <h1 style={{ fontSize: "17px", fontWeight: 800, color: C.txPrimary, margin: 0, display: "flex", alignItems: "center", gap: "8px" }}>
            <BarChart3 size={18} style={{ color: C.accent }} /> Security Analytics
          </h1>
          <p style={{ fontSize: "11px", color: C.txMuted, margin: "3px 0 0" }}>
            Alert statistics · <span style={{ color: C.accent }}>{timeRange}</span> window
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

      {/* Alert Volume Over Time */}
      <CardShell title="Alert Volume Over Time">
        {loading
          ? <Skeleton height={180} />
          : (
            <ResponsiveContainer width="100%" height={180}>
              <AreaChart data={volumeData} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="gVol" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={C.accent} stopOpacity={0.4} />
                    <stop offset="95%" stopColor={C.accent} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke={C.border} strokeDasharray="3 3" />
                <XAxis dataKey="time" tick={{ fill: C.txMuted, fontSize: 9 }}
                  tickFormatter={(v: string) => formatTick(v, timeRange)} />
                <YAxis tick={{ fill: C.txMuted, fontSize: 9 }} />
                <RTooltip content={<CustomTooltip />} />
                <Area type="monotone" dataKey="count" stroke={C.accent} fill="url(#gVol)" strokeWidth={2} name="Alerts" dot={false} />
              </AreaChart>
            </ResponsiveContainer>
          )}
      </CardShell>

      {/* Severity Donut + Top Rules */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
        <CardShell title="Severity Distribution">
          {loading
            ? <Skeleton height={230} />
            : (
              <>
                <ResponsiveContainer width="100%" height={160}>
                  <PieChart>
                    <Pie data={severityData} cx="50%" cy="50%" innerRadius={45} outerRadius={70} paddingAngle={3} dataKey="value">
                      {severityData.map((e, i) => <Cell key={i} fill={e.color} />)}
                    </Pie>
                    <RTooltip content={<CustomTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", justifyContent: "center", marginTop: "4px" }}>
                  {severityData.map(s => {
                    const pct = stats?.total ? Math.round(s.value / stats.total * 100) : 0;
                    return (
                      <div key={s.name} style={{ display: "flex", alignItems: "center", gap: "5px", fontSize: "11px" }}>
                        <div style={{ width: "8px", height: "8px", borderRadius: "50%", background: s.color, flexShrink: 0 }} />
                        <span style={{ color: C.txSecondary }}>{s.name}</span>
                        <span style={{ color: s.color, fontFamily: "monospace" }}>{s.value.toLocaleString()}</span>
                        <span style={{ color: C.txMuted }}>({pct}%)</span>
                      </div>
                    );
                  })}
                </div>
              </>
            )}
        </CardShell>

        <CardShell title="Top 10 Rules">
          {loading
            ? <Skeleton height={230} />
            : (
              <ResponsiveContainer width="100%" height={230}>
                <BarChart data={topRulesData} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
                  <YAxis type="category" dataKey="value" width={140} tick={{ fill: C.txSecondary, fontSize: 9 }} />
                  <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 9 }} />
                  <RTooltip content={<CustomTooltip />} />
                  <Bar dataKey="count" fill={C.accent} radius={[0, 3, 3, 0]} name="Alerts" />
                </BarChart>
              </ResponsiveContainer>
            )}
        </CardShell>
      </div>

      {/* Top Agents + Rule Categories */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
        <CardShell title="Top 10 Agents">
          {loading
            ? <Skeleton height={230} />
            : (
              <ResponsiveContainer width="100%" height={230}>
                <BarChart data={topAgentsData} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
                  <YAxis type="category" dataKey="value" width={120} tick={{ fill: C.txSecondary, fontSize: 9 }} />
                  <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 9 }} />
                  <RTooltip content={<CustomTooltip />} />
                  <Bar dataKey="count" fill={C.medium} radius={[0, 3, 3, 0]} name="Alerts" />
                </BarChart>
              </ResponsiveContainer>
            )}
        </CardShell>

        <CardShell title="Top Rule Categories">
          {loading
            ? <Skeleton height={230} />
            : (
              <ResponsiveContainer width="100%" height={230}>
                <BarChart data={ruleGroupsData} layout="vertical" margin={{ top: 0, right: 8, left: 0, bottom: 0 }}>
                  <CartesianGrid stroke={C.border} strokeDasharray="3 3" horizontal={false} />
                  <YAxis type="category" dataKey="value" width={120} tick={{ fill: C.txSecondary, fontSize: 9 }} />
                  <XAxis type="number" tick={{ fill: C.txMuted, fontSize: 9 }} />
                  <RTooltip content={<CustomTooltip />} />
                  <Bar dataKey="count" fill={C.healthy} radius={[0, 3, 3, 0]} name="Alerts" />
                </BarChart>
              </ResponsiveContainer>
            )}
        </CardShell>
      </div>

    </div>
  );
}
