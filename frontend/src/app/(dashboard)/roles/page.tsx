"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";

const C = {
  card:"#131D2D", secondary:"#182438", border:"#243247",
  critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6",
  healthy:"#22C55E", accent:"#3B82F6",
  txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B",
};

const ROLE_META: Record<string, { name: string; color: string; perms: string[] }> = {
  SUPER_ADMIN: {
    name: "Super Admin",
    color: "#A855F7",
    perms: ["All platform permissions", "Org management", "System config", "Billing"],
  },
  ORG_ADMIN: {
    name: "Org Admin",
    color: C.critical,
    perms: ["Manage org users", "View all events", "Manage incidents", "Configure integrations"],
  },
  ORG_ANALYST: {
    name: "Org Analyst",
    color: C.accent,
    perms: ["View events", "Manage incidents", "Run threat hunts", "Export reports"],
  },
  ORG_VIEWER: {
    name: "Org Viewer",
    color: C.txMuted,
    perms: ["Read-only access", "View dashboards", "View reports"],
  },
};

const ROLE_ORDER = ["SUPER_ADMIN", "ORG_ADMIN", "ORG_ANALYST", "ORG_VIEWER"];

export default function RolesPage() {
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    api.get<Array<{ role: string; count: number }>>("/admin/role-stats")
      .then((data) => {
        const m: Record<string, number> = {};
        data.forEach(row => { m[row.role] = row.count; });
        setCounts(m);
      })
      .catch(() => setError("Failed to load role stats"))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:"14px" }}>
      <div>
        <h1 style={{ fontSize:"17px", fontWeight:800, color:C.txPrimary, margin:0 }}>Roles & Permissions</h1>
        <p style={{ fontSize:"12px", color:C.txMuted, margin:"3px 0 0" }}>
          Platform RBAC — role definitions and permission scopes
        </p>
      </div>

      {error && (
        <div style={{ background:`${C.critical}18`, border:`1px solid ${C.critical}30`, borderRadius:"6px", padding:"10px 14px", fontSize:"12px", color:C.critical }}>
          {error}
        </div>
      )}

      <div style={{ display:"grid", gridTemplateColumns:"repeat(2,1fr)", gap:"12px" }}>
        {ROLE_ORDER.map(slug => {
          const meta = ROLE_META[slug];
          if (!meta) return null;
          const count = counts[slug] ?? 0;
          return (
            <div key={slug} style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"16px" }}>
              <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start", marginBottom:"10px" }}>
                <div style={{ display:"flex", alignItems:"center", gap:"10px" }}>
                  <div style={{
                    width:"36px", height:"36px", borderRadius:"8px",
                    background:`${meta.color}1a`, border:`1px solid ${meta.color}30`,
                    display:"flex", alignItems:"center", justifyContent:"center",
                    fontSize:"13px", fontWeight:800, color:meta.color,
                  }}>
                    {meta.name.charAt(0)}
                  </div>
                  <div>
                    <div style={{ fontSize:"13px", fontWeight:700, color:C.txPrimary }}>{meta.name}</div>
                    <div style={{ fontFamily:"monospace", fontSize:"10px", color:C.txMuted }}>{slug}</div>
                  </div>
                </div>
                {loading ? (
                  <div style={{ width:"48px", height:"20px", borderRadius:"4px", background:C.secondary, animation:"pulse 1.5s ease-in-out infinite" }} />
                ) : (
                  <span style={{
                    background:`${meta.color}1a`, color:meta.color,
                    border:`1px solid ${meta.color}30`,
                    borderRadius:"4px", padding:"2px 8px",
                    fontSize:"10px", fontWeight:700,
                  }}>
                    {count} {count === 1 ? "user" : "users"}
                  </span>
                )}
              </div>
              <div style={{ display:"flex", flexDirection:"column", gap:"4px" }}>
                {meta.perms.map(p => (
                  <div key={p} style={{ display:"flex", alignItems:"center", gap:"6px", fontSize:"11px", color:C.txSecondary }}>
                    <span style={{ color:C.healthy, fontSize:"10px" }}>✓</span> {p}
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
