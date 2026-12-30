"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import {
  LayoutDashboard, BarChart3, Globe, Radar, Bell, Activity,
  Network, Monitor, Bug, Target, Building2, Users, Server,
  Puzzle, Shield, Lock, FileText, Settings, ChevronDown,
  LogOut, Menu, Cpu, ScanSearch, BrainCircuit, BookOpen, Mail, Database,
} from "lucide-react";
import { useAuthStore, isSuperAdmin, type User } from "@/store/auth";
import { useThemeStore } from "@/store/theme";
import { logout } from "@/lib/api";

const S = {
  sidebar:    { background: "#0D1421", borderRight: "1px solid #243247", width: "240px", flexShrink: 0, display: "flex", flexDirection: "column" as const, height: "100vh", overflowY: "auto" as const, overflowX: "hidden" as const },
  logo:       { padding: "14px 16px 12px", borderBottom: "1px solid #243247" },
  logoSub:    { color: "#64748B", fontSize: "10px", marginTop: "4px" },
  nav:        { flex: 1, padding: "8px 8px 4px", overflowY: "auto" as const },
  section:    { marginBottom: "4px" },
  sectionHdr: { display: "flex", alignItems: "center", justifyContent: "space-between", padding: "6px 8px", cursor: "pointer", borderRadius: "5px", transition: "background 0.1s", userSelect: "none" as const },
  sectionLbl: { fontSize: "10px", fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase" as const, color: "#64748B" },
  items:      { paddingBottom: "4px" },
  item:       (active: boolean) => ({
    display: "flex", alignItems: "center", gap: "9px",
    padding: "7px 8px", borderRadius: "6px", marginBottom: "1px",
    cursor: "pointer", transition: "all 0.1s", fontSize: "12px",
    fontWeight: active ? 600 : 400, textDecoration: "none",
    background: active ? "rgba(59,130,246,0.15)" : "transparent",
    color: active ? "#E5E7EB" : "#94A3B8",
    borderLeft: active ? "2px solid #3B82F6" : "2px solid transparent",
  }),
  itemIcon:   (active: boolean) => ({ color: active ? "#3B82F6" : "#64748B", flexShrink: 0 }),
  user:       { padding: "10px", borderTop: "1px solid #243247" },
  userCard:   { background: "#182438", borderRadius: "7px", padding: "9px 10px", display: "flex", alignItems: "center", gap: "9px", marginBottom: "6px" },
  userAvatar: { width: "30px", height: "30px", borderRadius: "7px", background: "#1D4ED8", display: "flex", alignItems: "center", justifyContent: "center", color: "#fff", fontWeight: 700, fontSize: "12px", flexShrink: 0 },
  userInfo:   { flex: 1, minWidth: 0 },
  userName:   { color: "#E5E7EB", fontWeight: 600, fontSize: "12px", whiteSpace: "nowrap" as const, overflow: "hidden", textOverflow: "ellipsis" },
  userRole:   { color: "#64748B", fontSize: "10px", marginTop: "1px" },
  signOut:    { width: "100%", display: "flex", alignItems: "center", gap: "8px", padding: "7px 10px", borderRadius: "6px", border: "none", background: "transparent", color: "#64748B", fontSize: "12px", cursor: "pointer", transition: "all 0.1s", fontFamily: "inherit" },
};

type NavItem = { href: string; label: string; icon: React.ElementType; superAdmin?: boolean };
type Section = { id: string; label: string; items: NavItem[] };

const NAV: Section[] = [
  {
    id: "overview", label: "Overview", items: [
      { href: "/overview",             label: "Dashboard",          icon: LayoutDashboard },
      { href: "/security-analytics",   label: "Security Analytics", icon: BarChart3 },
      { href: "/threat-intelligence",  label: "Threat Intelligence",icon: Globe },
    ],
  },
  {
    id: "secops", label: "Security Operations", items: [
      { href: "/threat-detection",     label: "Threat Detection",         icon: Radar },
      { href: "/incidents",            label: "Incidents & Alerts",       icon: Bell },
      { href: "/alert-management",    label: "Alert Management",         icon: ScanSearch },
      { href: "/events",               label: "Security Events",          icon: Activity },
      { href: "/network",              label: "Network Monitoring",       icon: Network },
      { href: "/endpoints",            label: "Endpoint Security",        icon: Monitor },
      { href: "/vulnerabilities",      label: "Vulnerability Management", icon: Bug },
      { href: "/attack-surface",       label: "Attack Surface",           icon: Target },
      { href: "/compliance",           label: "Policies & Compliance",    icon: Shield },
    ],
  },
  {
    id: "platform", label: "Platform Management", items: [
      { href: "/organizations",        label: "Organizations",           icon: Building2, superAdmin: true },
      { href: "/users",                label: "Users & Teams",           icon: Users },
      { href: "/agent-management",      label: "Agent Management",        icon: Cpu },
      { href: "/assets",               label: "Assets & Infrastructure", icon: Server },
      { href: "/integrations",         label: "Integrations",            icon: Puzzle },
      { href: "/roles",                label: "Roles & Permissions",     icon: Lock },
    ],
  },
  {
    id: "intelligence", label: "Intelligence", items: [
      { href: "/rules",                label: "Alert Rules",  icon: BookOpen },
      { href: "/mitre",                label: "MITRE ATT&CK", icon: Shield },
      { href: "/ai-analyst",           label: "AI Analyst",   icon: BrainCircuit },
    ],
  },
  {
    id: "system", label: "System", items: [
      { href: "/scheduler",     label: "Scheduler",          icon: Activity },
      { href: "/audit-logs",    label: "Audit Logs",         icon: FileText },
      { href: "/notifications", label: "Email & Notifications", icon: Mail },
      { href: "/redis",         label: "Caching",            icon: Database },
      { href: "/settings",      label: "Settings",           icon: Settings },
    ],
  },
];

function NavItemEl({ item, accent }: { item: NavItem; accent: string }) {
  const pathname = usePathname();
  const active = pathname === item.href || pathname.startsWith(item.href + "/");
  const Icon = item.icon;
  return (
    <Link href={item.href} style={{
      ...S.item(active),
      background: active ? `${accent}26` : "transparent",
      borderLeft: active ? `2px solid ${accent}` : "2px solid transparent",
    }}
      onMouseEnter={e => { if (!active) { (e.currentTarget as HTMLAnchorElement).style.background = "rgba(255,255,255,0.04)"; (e.currentTarget as HTMLAnchorElement).style.color = "#E5E7EB"; } }}
      onMouseLeave={e => { if (!active) { (e.currentTarget as HTMLAnchorElement).style.background = "transparent"; (e.currentTarget as HTMLAnchorElement).style.color = "#94A3B8"; } }}>
      <Icon size={14} style={{ ...S.itemIcon(active), color: active ? accent : "#64748B" }} />
      <span style={{ flex: 1 }}>{item.label}</span>
      {active && <div style={{ width: "5px", height: "5px", borderRadius: "50%", background: accent }} />}
    </Link>
  );
}

function SectionEl({ section, user, accent }: { section: Section; user: User | null; accent: string }) {
  const [open, setOpen] = useState(true);
  const items = section.items.filter(i => !i.superAdmin || isSuperAdmin(user));
  if (items.length === 0) return null;
  return (
    <div style={S.section}>
      <div style={S.sectionHdr} onClick={() => setOpen(o => !o)}
        onMouseEnter={e => { (e.currentTarget as HTMLDivElement).style.background = "rgba(255,255,255,0.03)"; }}
        onMouseLeave={e => { (e.currentTarget as HTMLDivElement).style.background = "transparent"; }}>
        <span style={S.sectionLbl}>{section.label}</span>
        <ChevronDown size={11} style={{ color: "#475569", transform: open ? "rotate(0)" : "rotate(-90deg)", transition: "transform 0.15s" }} />
      </div>
      {open && (
        <div style={S.items}>
          {items.map(item => <NavItemEl key={item.href} item={item} accent={accent} />)}
        </div>
      )}
    </div>
  );
}

export default function Sidebar() {
  const { user } = useAuthStore();
  const accentHex = useThemeStore(s => s.accentHex());
  return (
    <aside style={S.sidebar}>
      {/* Logo */}
      <div style={S.logo}>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/logo-white.png" alt="Cyguru" style={{ height: "22px", width: "auto", maxWidth: "100%", display: "block" }} />
        <div style={S.logoSub}>Security Operations Platform</div>
      </div>

      {/* Nav sections */}
      <nav style={S.nav}>
        {NAV.map(s => <SectionEl key={s.id} section={s} user={user} accent={accentHex} />)}
      </nav>

      {/* User */}
      <div style={S.user}>
        <div style={S.userCard}>
          <div style={S.userAvatar}>{user?.full_name?.[0]?.toUpperCase() ?? "?"}</div>
          <div style={S.userInfo}>
            <div style={S.userName}>{user?.full_name ?? "—"}</div>
            <div style={S.userRole}>{user?.role?.replace(/_/g, " ") ?? "—"}</div>
          </div>
          <div style={{ width: "7px", height: "7px", borderRadius: "50%", background: "#22C55E", flexShrink: 0 }} />
        </div>
        <button style={S.signOut} onClick={logout}
          onMouseEnter={e => { (e.currentTarget as HTMLButtonElement).style.color = "#EF4444"; (e.currentTarget as HTMLButtonElement).style.background = "rgba(239,68,68,0.08)"; }}
          onMouseLeave={e => { (e.currentTarget as HTMLButtonElement).style.color = "#64748B"; (e.currentTarget as HTMLButtonElement).style.background = "transparent"; }}>
          <LogOut size={13} />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
