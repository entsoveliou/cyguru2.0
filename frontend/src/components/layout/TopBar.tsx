"use client";

import { useState, useEffect, useRef, useCallback } from "react";
import { Search, Bell, ChevronDown, X } from "lucide-react";
import { useAuthStore } from "@/store/auth";
import { usePathname } from "next/navigation";
import { api } from "@/lib/api";

const CRUMB: Record<string, string> = {
  overview: "Dashboard", "security-analytics": "Security Analytics",
  "threat-intelligence": "Threat Intelligence", "threat-detection": "Threat Detection",
  incidents: "Incidents & Alerts", events: "Security Events",
  network: "Network Monitoring", endpoints: "Endpoint Security",
  vulnerabilities: "Vulnerability Management", "attack-surface": "Attack Surface",
  organizations: "Organizations", users: "Users & Teams",
  assets: "Assets", integrations: "Integrations",
  compliance: "Policies & Compliance", roles: "Roles & Permissions",
  "audit-logs": "Audit Logs", notifications: "Email & Notifications",
  settings: "Settings", agents: "Agents", admin: "Admin", analyst: "AI Analyst",
  mitre: "MITRE ATT&CK", redis: "Redis Monitor",
  "alert-management": "Alert Management", rules: "Alert Rules",
  "agent-management": "Agent Management",
};

const QUICK_LINKS = [
  { label: "Open Incidents",      href: "/incidents" },
  { label: "Security Events",     href: "/events" },
  { label: "Vulnerabilities",     href: "/vulnerabilities" },
  { label: "Threat Intelligence", href: "/threat-intelligence" },
  { label: "Audit Logs",          href: "/audit-logs" },
  { label: "Settings",            href: "/settings" },
];

const SEV_COLOR: Record<string, string> = {
  critical: "#EF4444", high: "#F97316", medium: "#F59E0B", low: "#3B82F6",
};

interface Notification {
  id: string;
  text: string;
  time: string;
  severity: string;
}

const READ_KEY = "cyguru_notifs_read";

function getReadSet(): Set<string> {
  try { return new Set(JSON.parse(localStorage.getItem(READ_KEY) ?? "[]")); }
  catch { return new Set(); }
}
function saveReadSet(s: Set<string>) {
  try { localStorage.setItem(READ_KEY, JSON.stringify([...s].slice(-500))); }
  catch { /* noop */ }
}

export default function TopBar() {
  const { user } = useAuthStore();
  const pathname = usePathname();
  const seg = pathname.split("/").filter(Boolean)[0] ?? "overview";
  const title = CRUMB[seg] ?? seg;

  const [search, setSearch]           = useState("");
  const [showSearch, setShowSearch]   = useState(false);
  const [showNotifs, setShowNotifs]   = useState(false);
  const [showUser, setShowUser]       = useState(false);
  const [notifs, setNotifs]           = useState<Notification[]>([]);
  const [readIds, setReadIds]         = useState<Set<string>>(new Set());
  const [loadingN, setLoadingN]       = useState(false);
  const [healthy, setHealthy]         = useState<boolean | null>(null);
  const searchRef  = useRef<HTMLInputElement>(null);
  const notifsRef  = useRef<HTMLDivElement>(null);

  const fetchNotifs = useCallback(() => {
    setLoadingN(true);
    api.get<{ notifications: Notification[] }>("/notifications?limit=10")
      .then(d => { setNotifs(d.notifications ?? []); setLoadingN(false); })
      .catch(() => { setLoadingN(false); });
  }, []);

  useEffect(() => {
    setReadIds(getReadSet());
    fetchNotifs();
    const t = setInterval(fetchNotifs, 60_000);
    return () => clearInterval(t);
  }, [fetchNotifs]);

  useEffect(() => {
    function checkHealth() {
      fetch("/api/health")
        .then(r => r.json())
        .then(d => setHealthy(d?.status === "ok"))
        .catch(() => setHealthy(false));
    }
    checkHealth();
    const t = setInterval(checkHealth, 30_000);
    return () => clearInterval(t);
  }, []);

  const unread = notifs.filter(n => !readIds.has(n.id)).length;

  function markAllRead() {
    const next = new Set(readIds);
    notifs.forEach(n => next.add(n.id));
    setReadIds(next);
    saveReadSet(next);
  }

  useEffect(() => {
    function handleKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === "k") { e.preventDefault(); setShowSearch(true); searchRef.current?.focus(); }
      if (e.key === "Escape") { setShowSearch(false); setSearch(""); setShowNotifs(false); setShowUser(false); }
    }
    document.addEventListener("keydown", handleKey);
    return () => document.removeEventListener("keydown", handleKey);
  }, []);

  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (notifsRef.current && !notifsRef.current.contains(e.target as Node)) setShowNotifs(false);
    }
    document.addEventListener("mousedown", handleClick);
    return () => document.removeEventListener("mousedown", handleClick);
  }, []);

  const filtered = search ? QUICK_LINKS.filter(l => l.label.toLowerCase().includes(search.toLowerCase())) : QUICK_LINKS;

  return (
    <header style={{
      height: "52px", display: "flex", alignItems: "center",
      justifyContent: "space-between", padding: "0 20px",
      background: "#090E18", borderBottom: "1px solid #243247",
      flexShrink: 0, gap: "16px", position: "relative", zIndex: 20,
    }}>
      {/* Breadcrumb */}
      <div style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "12px", color: "#64748B", whiteSpace: "nowrap" }}>
        <span>Cyguru</span>
        <span style={{ color: "#243247" }}>/</span>
        <span style={{ color: "#E5E7EB", fontWeight: 600 }}>{title}</span>
      </div>

      {/* Right cluster */}
      <div style={{ display: "flex", alignItems: "center", gap: "8px", flexShrink: 0 }}>

        {/* Search */}
        <div style={{ position: "relative" }}>
          <div style={{
            display: "flex", alignItems: "center", gap: "7px",
            background: "#131D2D", border: "1px solid #243247",
            borderRadius: "6px", padding: "5px 10px", cursor: "text",
            transition: "border-color 0.15s", width: showSearch ? "240px" : "180px",
          }}
            onClick={() => { setShowSearch(true); searchRef.current?.focus(); }}>
            <Search size={12} style={{ color: "#64748B", flexShrink: 0 }} />
            <input
              ref={searchRef}
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search… ⌘K"
              style={{
                background: "transparent", border: "none", outline: "none",
                color: "#E5E7EB", fontSize: "12px", width: "100%", fontFamily: "inherit",
              }}
              onFocus={() => setShowSearch(true)}
            />
            {search && <X size={11} style={{ color: "#64748B", cursor: "pointer" }} onClick={() => { setSearch(""); setShowSearch(false); }} />}
          </div>
          {showSearch && (
            <div style={{
              position: "absolute", top: "calc(100% + 6px)", right: 0,
              background: "#131D2D", border: "1px solid #243247",
              borderRadius: "8px", width: "280px", padding: "6px",
              boxShadow: "0 8px 24px rgba(0,0,0,0.5)", zIndex: 100,
            }}>
              <div style={{ padding: "4px 8px 6px", fontSize: "10px", fontWeight: 700, color: "#64748B", textTransform: "uppercase", letterSpacing: "0.06em" }}>Quick navigation</div>
              {filtered.map(l => (
                <a key={l.href} href={l.href} style={{
                  display: "flex", alignItems: "center", gap: "8px", padding: "7px 8px",
                  borderRadius: "5px", color: "#94A3B8", fontSize: "12px", textDecoration: "none", transition: "all 0.1s",
                }}
                  onMouseEnter={e => { (e.currentTarget as HTMLAnchorElement).style.background = "#182438"; (e.currentTarget as HTMLAnchorElement).style.color = "#E5E7EB"; }}
                  onMouseLeave={e => { (e.currentTarget as HTMLAnchorElement).style.background = "transparent"; (e.currentTarget as HTMLAnchorElement).style.color = "#94A3B8"; }}>
                  {l.label}
                </a>
              ))}
            </div>
          )}
        </div>

        {/* System health */}
        <div style={{ display: "flex", alignItems: "center", gap: "5px", padding: "4px 8px", background: "#131D2D", border: `1px solid ${healthy === false ? "#EF444440" : "#243247"}`, borderRadius: "5px", fontSize: "11px", color: healthy === false ? "#EF4444" : "#22C55E", cursor: "default" }}>
          <div style={{ width: "6px", height: "6px", borderRadius: "50%", background: healthy === false ? "#EF4444" : "#22C55E", animation: healthy !== false ? "pulse-dot 2s ease-in-out infinite" : "none" }} />
          {healthy === false ? "API unreachable" : "All systems operational"}
        </div>

        {/* Notifications */}
        <div ref={notifsRef} style={{ position: "relative" }}>
          <button
            onClick={() => { setShowNotifs(v => !v); setShowUser(false); if (!showNotifs) fetchNotifs(); }}
            style={{
              position: "relative", width: "32px", height: "32px", borderRadius: "6px",
              background: "#131D2D", border: "1px solid #243247",
              display: "flex", alignItems: "center", justifyContent: "center",
              cursor: "pointer", transition: "all 0.15s",
            }}
            onMouseEnter={e => { (e.currentTarget as HTMLButtonElement).style.borderColor = "#2D3E55"; }}
            onMouseLeave={e => { (e.currentTarget as HTMLButtonElement).style.borderColor = "#243247"; }}>
            <Bell size={14} style={{ color: "#94A3B8" }} />
            {unread > 0 && (
              <span style={{
                position: "absolute", top: "5px", right: "5px", width: "7px", height: "7px",
                borderRadius: "50%", background: "#EF4444", border: "1.5px solid #090E18",
              }} />
            )}
          </button>
          {showNotifs && (
            <div style={{
              position: "absolute", top: "calc(100% + 8px)", right: 0,
              background: "#131D2D", border: "1px solid #243247", borderRadius: "8px",
              width: "340px", boxShadow: "0 8px 24px rgba(0,0,0,0.5)", zIndex: 100,
            }}>
              <div style={{ padding: "10px 14px 8px", display: "flex", justifyContent: "space-between", alignItems: "center", borderBottom: "1px solid #243247" }}>
                <span style={{ fontSize: "12px", fontWeight: 700, color: "#E5E7EB" }}>
                  Alerts {unread > 0 && <span style={{ background: "#EF44441a", color: "#EF4444", fontSize: "10px", padding: "1px 5px", borderRadius: "4px", marginLeft: "4px" }}>{unread} new</span>}
                </span>
                {unread > 0 && (
                  <span style={{ fontSize: "10px", color: "#3B82F6", cursor: "pointer" }} onClick={markAllRead}>Mark all read</span>
                )}
              </div>

              {loadingN ? (
                <div style={{ padding: "20px 14px", display: "flex", flexDirection: "column", gap: "8px" }}>
                  {[1,2,3].map(i => <div key={i} style={{ height: "32px", borderRadius: "4px", background: "#182438" }} />)}
                </div>
              ) : notifs.length === 0 ? (
                <div style={{ padding: "24px 14px", textAlign: "center", color: "#64748B", fontSize: "12px" }}>No recent alerts</div>
              ) : (
                notifs.map(n => {
                  const isRead = readIds.has(n.id);
                  const col = SEV_COLOR[n.severity] ?? "#64748B";
                  return (
                    <div key={n.id} style={{ padding: "9px 14px", borderBottom: "1px solid #1A2535", display: "flex", gap: "10px", alignItems: "flex-start", background: isRead ? "transparent" : "rgba(59,130,246,0.03)" }}>
                      <div style={{ width: "7px", height: "7px", borderRadius: "50%", background: col, marginTop: "4px", flexShrink: 0 }} />
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ fontSize: "11px", color: isRead ? "#64748B" : "#E5E7EB", lineHeight: 1.4, overflow: "hidden", display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical" as const }}>{n.text}</div>
                        <div style={{ fontSize: "10px", color: "#475569", marginTop: "2px" }}>{n.time}</div>
                      </div>
                      {!isRead && <div style={{ width: "5px", height: "5px", borderRadius: "50%", background: "#3B82F6", flexShrink: 0, marginTop: "5px" }} />}
                    </div>
                  );
                })
              )}

              <div style={{ padding: "8px 14px", textAlign: "center", borderTop: "1px solid #1A2535" }}>
                <a href="/incidents" style={{ fontSize: "11px", color: "#3B82F6", textDecoration: "none" }}>View all in Incidents →</a>
              </div>
            </div>
          )}
        </div>

        {/* User menu */}
        <div style={{ position: "relative" }}>
          <div style={{
            display: "flex", alignItems: "center", gap: "7px", cursor: "pointer",
            padding: "4px 8px 4px 4px", borderRadius: "6px", transition: "background 0.15s",
          }}
            onClick={() => { setShowUser(v => !v); setShowNotifs(false); }}
            onMouseEnter={e => { (e.currentTarget as HTMLDivElement).style.background = "#131D2D"; }}
            onMouseLeave={e => { (e.currentTarget as HTMLDivElement).style.background = "transparent"; }}>
            <div style={{ width: "26px", height: "26px", borderRadius: "6px", background: "#1D4ED8", display: "flex", alignItems: "center", justifyContent: "center", color: "#fff", fontWeight: 700, fontSize: "11px" }}>
              {user?.full_name?.[0]?.toUpperCase() ?? "?"}
            </div>
            <span style={{ fontSize: "12px", fontWeight: 500, color: "#E5E7EB" }}>{user?.full_name?.split(" ")[0] ?? "User"}</span>
            <ChevronDown size={11} style={{ color: "#64748B" }} />
          </div>
          {showUser && (
            <div style={{
              position: "absolute", top: "calc(100% + 6px)", right: 0,
              background: "#131D2D", border: "1px solid #243247", borderRadius: "8px",
              width: "200px", boxShadow: "0 8px 24px rgba(0,0,0,0.5)", zIndex: 100, padding: "6px",
            }}>
              <div style={{ padding: "8px 10px 10px", borderBottom: "1px solid #243247", marginBottom: "4px" }}>
                <div style={{ fontSize: "12px", fontWeight: 600, color: "#E5E7EB" }}>{user?.full_name}</div>
                <div style={{ fontSize: "10px", color: "#64748B", marginTop: "1px" }}>{user?.email}</div>
              </div>
              {[{ href: "/settings", label: "Account Settings" }, { href: "/audit-logs", label: "My Activity" }].map(l => (
                <a key={l.href} href={l.href} style={{ display: "block", padding: "7px 10px", borderRadius: "5px", fontSize: "12px", color: "#94A3B8", textDecoration: "none", transition: "all 0.1s" }}
                  onMouseEnter={e => { (e.currentTarget as HTMLAnchorElement).style.background = "#182438"; (e.currentTarget as HTMLAnchorElement).style.color = "#E5E7EB"; }}
                  onMouseLeave={e => { (e.currentTarget as HTMLAnchorElement).style.background = "transparent"; (e.currentTarget as HTMLAnchorElement).style.color = "#94A3B8"; }}>
                  {l.label}
                </a>
              ))}
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
