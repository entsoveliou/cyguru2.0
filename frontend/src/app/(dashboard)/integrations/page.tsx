"use client";

import { useEffect, useState, useCallback } from "react";
import {
  Mail, MessageSquare, AlertCircle, Ticket, ChevronDown, ChevronUp,
  CheckCircle2, XCircle, Clock, Trash2, Send, Eye, EyeOff, Loader2,
} from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface SmtpProvider {
  type: string;
  display_name: string;
  description: string;
  free_tier: string;
  docs_url: string;
  username_label: string;
  username_placeholder: string;
  username_fixed?: string;
  password_label: string;
  password_placeholder: string;
  connected: boolean;
  last_tested_at: string | null;
  test_status: string | null;
  test_error: string | null;
  saved_config?: { username: string; password: string; sender: string };
}

interface OtherIntegration {
  type: string;
  display_name: string;
  category: string;
  description: string;
  coming_soon: boolean;
}

const PROVIDER_ICONS: Record<string, string> = {
  smtp_resend:  "R",
  smtp_brevo:   "B",
  smtp_gmail:   "G",
  smtp_mailgun: "M",
  slack:        "Sl",
  pagerduty:    "PD",
  jira:         "J",
  teams:        "Te",
  opsgenie:     "OG",
  splunk:       "Sp",
};

const PROVIDER_COLORS: Record<string, string> = {
  smtp_resend:  "#0A0A0A",
  smtp_brevo:   "#0B996E",
  smtp_gmail:   "#EA4335",
  smtp_mailgun: "#F06B22",
  slack:        "#4A154B",
  pagerduty:    "#06AC38",
  jira:         "#0052CC",
  teams:        "#6264A7",
  opsgenie:     "#172B4D",
  splunk:       "#00A1B1",
};

const CATEGORY_ICONS: Record<string, React.ElementType> = {
  email: Mail, alerting: AlertCircle, ticketing: Ticket, siem: MessageSquare,
};

function StatusBadge({ connected, testStatus, lastTested }: { connected: boolean; testStatus: string | null; lastTested: string | null }) {
  if (!connected) return (
    <span style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.txMuted}1a`, color: C.txMuted, border: `1px solid ${C.txMuted}30` }}>Not configured</span>
  );
  if (testStatus === "ok") return (
    <span style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.healthy}1a`, color: C.healthy, border: `1px solid ${C.healthy}30`, display: "inline-flex", alignItems: "center", gap: "4px" }}>
      <CheckCircle2 size={9} /> Connected
    </span>
  );
  if (testStatus === "failed") return (
    <span style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.critical}1a`, color: C.critical, border: `1px solid ${C.critical}30`, display: "inline-flex", alignItems: "center", gap: "4px" }}>
      <XCircle size={9} /> Test failed
    </span>
  );
  return (
    <span style={{ fontSize: "10px", padding: "2px 7px", borderRadius: "4px", background: `${C.medium}1a`, color: C.medium, border: `1px solid ${C.medium}30`, display: "inline-flex", alignItems: "center", gap: "4px" }}>
      <Clock size={9} /> Saved — not tested
    </span>
  );
}

function SmtpCard({ provider, onSaved, onDeleted }: {
  provider: SmtpProvider;
  onSaved: () => void;
  onDeleted: () => void;
}) {
  const [expanded, setExpanded]     = useState(!provider.connected);
  const [username, setUsername]     = useState(provider.saved_config?.username ?? "");
  const [password, setPassword]     = useState("");
  const [sender, setSender]         = useState(provider.saved_config?.sender ?? "alerts@cyguru.io");
  const [testTo, setTestTo]         = useState("");
  const [showPw, setShowPw]         = useState(false);
  const [saving, setSaving]         = useState(false);
  const [testing, setTesting]       = useState(false);
  const [deleting, setDeleting]     = useState(false);
  const [msg, setMsg]               = useState<{ ok: boolean; text: string } | null>(null);

  const isFixed = !!provider.username_fixed;

  async function save() {
    if (!password && !provider.connected) { setMsg({ ok: false, text: "Password / API key is required" }); return; }
    setSaving(true); setMsg(null);
    try {
      await api.put(`/integrations/${provider.type}`, {
        username: isFixed ? provider.username_fixed : username,
        password: password || "UNCHANGED",
        sender,
      });
      setMsg({ ok: true, text: "Saved. Send a test email to verify." });
      onSaved();
    } catch (e: unknown) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setSaving(false);
    }
  }

  async function test() {
    if (!testTo) { setMsg({ ok: false, text: "Enter a recipient email to test" }); return; }
    setTesting(true); setMsg(null);
    try {
      await api.post(`/integrations/${provider.type}/test`, { to: testTo });
      setMsg({ ok: true, text: `Test email sent to ${testTo} ✓` });
      onSaved();
    } catch (e: unknown) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setTesting(false);
    }
  }

  async function del() {
    if (!confirm(`Remove ${provider.display_name} integration?`)) return;
    setDeleting(true);
    try {
      await api.delete(`/integrations/${provider.type}`);
      onDeleted();
    } catch (e: unknown) {
      setMsg({ ok: false, text: (e as Error).message });
      setDeleting(false);
    }
  }

  const iconColor = PROVIDER_COLORS[provider.type] ?? C.accent;

  return (
    <div style={{ background: C.card, border: `1px solid ${provider.connected ? (provider.test_status === "ok" ? `${C.healthy}40` : C.border) : C.border}`, borderRadius: "8px", overflow: "hidden" }}>
      <div
        style={{ display: "flex", alignItems: "center", gap: "14px", padding: "14px 16px", cursor: "pointer" }}
        onClick={() => setExpanded(e => !e)}
        onMouseEnter={e => { (e.currentTarget as HTMLDivElement).style.background = "#182438"; }}
        onMouseLeave={e => { (e.currentTarget as HTMLDivElement).style.background = "transparent"; }}
      >
        <div style={{ width: "36px", height: "36px", borderRadius: "8px", background: iconColor, display: "flex", alignItems: "center", justifyContent: "center", fontWeight: 800, fontSize: "13px", color: "#fff", flexShrink: 0 }}>
          {PROVIDER_ICONS[provider.type]}
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <span style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary }}>{provider.display_name}</span>
            <StatusBadge connected={provider.connected} testStatus={provider.test_status} lastTested={provider.last_tested_at} />
          </div>
          <div style={{ fontSize: "11px", color: C.txMuted, marginTop: "2px" }}>{provider.description}</div>
        </div>
        <span style={{ fontSize: "10px", color: C.txMuted, whiteSpace: "nowrap", flexShrink: 0 }}>{provider.free_tier}</span>
        {!expanded && !provider.connected && (
          <span style={{ fontSize: "10px", color: C.accent, whiteSpace: "nowrap", flexShrink: 0, fontWeight: 600 }}>Configure →</span>
        )}
        {expanded ? <ChevronUp size={14} style={{ color: C.txMuted, flexShrink: 0 }} /> : <ChevronDown size={14} style={{ color: C.txMuted, flexShrink: 0 }} />}
      </div>

      {expanded && (
        <div style={{ borderTop: `1px solid ${C.border}`, padding: "16px", display: "flex", flexDirection: "column", gap: "12px" }}>

          {/* Form */}
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
            {!isFixed && (
              <div style={{ display: "flex", flexDirection: "column", gap: "5px" }}>
                <label style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em" }}>{provider.username_label}</label>
                <input value={username} onChange={e => setUsername(e.target.value)}
                  placeholder={provider.username_placeholder}
                  style={{ padding: "7px 10px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txPrimary, fontSize: "12px", outline: "none", fontFamily: "inherit" }} />
              </div>
            )}
            <div style={{ display: "flex", flexDirection: "column", gap: "5px", gridColumn: isFixed ? "1 / 3" : undefined }}>
              <label style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em" }}>{provider.password_label}</label>
              <div style={{ position: "relative" }}>
                <input
                  type={showPw ? "text" : "password"}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder={provider.connected ? "Leave blank to keep existing" : provider.password_placeholder}
                  style={{ width: "100%", padding: "7px 32px 7px 10px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txPrimary, fontSize: "12px", outline: "none", fontFamily: "monospace", boxSizing: "border-box" }}
                />
                <button onClick={() => setShowPw(v => !v)} style={{ position: "absolute", right: "8px", top: "50%", transform: "translateY(-50%)", background: "none", border: "none", cursor: "pointer", color: C.txMuted, padding: 0 }}>
                  {showPw ? <EyeOff size={12} /> : <Eye size={12} />}
                </button>
              </div>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "5px" }}>
              <label style={{ fontSize: "10px", fontWeight: 700, color: C.txMuted, textTransform: "uppercase", letterSpacing: "0.06em" }}>Sender Email</label>
              <input value={sender} onChange={e => setSender(e.target.value)}
                placeholder="alerts@yourdomain.com"
                style={{ padding: "7px 10px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txPrimary, fontSize: "12px", outline: "none", fontFamily: "inherit" }} />
            </div>
          </div>

          {/* Actions */}
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <button onClick={save} disabled={saving}
              style={{ display: "flex", alignItems: "center", gap: "5px", padding: "7px 14px", background: C.accent, border: "none", borderRadius: "5px", color: "#fff", fontSize: "11px", fontWeight: 700, cursor: "pointer", fontFamily: "inherit" }}>
              {saving ? <Loader2 size={11} style={{ animation: "spin 1s linear infinite" }} /> : null}
              {saving ? "Saving…" : "Save"}
            </button>

            {provider.connected && (
              <>
                <input value={testTo} onChange={e => setTestTo(e.target.value)}
                  placeholder="test@email.com"
                  style={{ padding: "6px 10px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txPrimary, fontSize: "11px", outline: "none", fontFamily: "inherit", width: "180px" }} />
                <button onClick={test} disabled={testing}
                  style={{ display: "flex", alignItems: "center", gap: "5px", padding: "7px 12px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txSecondary, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
                  {testing ? <Loader2 size={11} style={{ animation: "spin 1s linear infinite" }} /> : <Send size={11} />}
                  {testing ? "Sending…" : "Send Test"}
                </button>
                <button onClick={del} disabled={deleting}
                  style={{ display: "flex", alignItems: "center", gap: "5px", padding: "7px 10px", background: `${C.critical}1a`, border: `1px solid ${C.critical}30`, borderRadius: "5px", color: C.critical, fontSize: "11px", cursor: "pointer", fontFamily: "inherit", marginLeft: "auto" }}>
                  <Trash2 size={11} /> {deleting ? "Removing…" : "Remove"}
                </button>
              </>
            )}
          </div>

          {/* Error / test-failed detail */}
          {provider.test_status === "failed" && provider.test_error && (
            <div style={{ background: `${C.critical}0d`, border: `1px solid ${C.critical}30`, borderRadius: "5px", padding: "8px 10px", fontSize: "11px", color: "#FCA5A5" }}>
              <strong>Last test failed:</strong> {provider.test_error}
            </div>
          )}

          {msg && (
            <div style={{ background: msg.ok ? `${C.healthy}0d` : `${C.critical}0d`, border: `1px solid ${msg.ok ? C.healthy : C.critical}30`, borderRadius: "5px", padding: "8px 10px", fontSize: "11px", color: msg.ok ? C.healthy : "#FCA5A5" }}>
              {msg.text}
            </div>
          )}

          <a href={provider.docs_url} target="_blank" rel="noreferrer"
            style={{ fontSize: "10px", color: C.accent, textDecoration: "none" }}>
            Setup guide → {provider.docs_url}
          </a>
        </div>
      )}
    </div>
  );
}

function OtherCard({ item }: { item: OtherIntegration }) {
  const Icon = CATEGORY_ICONS[item.category] ?? Mail;
  const iconColor = PROVIDER_COLORS[item.type] ?? C.txMuted;
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", padding: "14px 16px", display: "flex", alignItems: "center", gap: "14px", opacity: 0.6 }}>
      <div style={{ width: "36px", height: "36px", borderRadius: "8px", background: iconColor, display: "flex", alignItems: "center", justifyContent: "center", fontWeight: 800, fontSize: "13px", color: "#fff", flexShrink: 0 }}>
        {PROVIDER_ICONS[item.type] ?? <Icon size={16} />}
      </div>
      <div style={{ flex: 1 }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <span style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary }}>{item.display_name}</span>
          <span style={{ fontSize: "10px", padding: "1px 6px", borderRadius: "4px", background: `${C.txMuted}20`, color: C.txMuted, border: `1px solid ${C.txMuted}20` }}>Coming soon</span>
        </div>
        <div style={{ fontSize: "11px", color: C.txMuted, marginTop: "2px" }}>{item.description}</div>
      </div>
    </div>
  );
}

export default function IntegrationsPage() {
  const [smtp, setSmtp]   = useState<SmtpProvider[]>([]);
  const [other, setOther] = useState<OtherIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const load = useCallback(() => {
    setLoading(true); setError("");
    api.get<{ smtp: SmtpProvider[]; other: OtherIntegration[] }>("/integrations")
      .then(d => { setSmtp(d.smtp); setOther(d.other); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, []);

  useEffect(() => { load(); }, [load]);

  const connectedCount = smtp.filter(p => p.connected).length;

  return (
    <div style={{ padding: "20px 24px", display: "flex", flexDirection: "column", gap: "20px" }}>

      {/* Header */}
      <div>
        <h1 style={{ fontSize: "17px", fontWeight: 800, color: C.txPrimary, margin: 0 }}>Integrations</h1>
        <p style={{ fontSize: "12px", color: C.txMuted, margin: "3px 0 0" }}>
          Connect Cyguru to your email relay and third-party services
          {connectedCount > 0 && ` · ${connectedCount} active`}
        </p>
      </div>

      {error && (
        <div style={{ background: `${C.critical}1a`, border: `1px solid ${C.critical}40`, borderRadius: "6px", padding: "10px 14px", fontSize: "12px", color: C.critical }}>{error}</div>
      )}

      {/* Email relays */}
      <div>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "10px" }}>
          <Mail size={13} style={{ color: C.accent }} />
          <span style={{ fontSize: "12px", fontWeight: 700, color: C.txSecondary, textTransform: "uppercase", letterSpacing: "0.07em" }}>Email Relay</span>
          <span style={{ fontSize: "10px", color: C.txMuted }}>— alerts, notifications, password resets</span>
        </div>

        {loading ? (
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {[1,2,3,4].map(i => <div key={i} style={{ height: "64px", borderRadius: "8px", background: C.card, animation: "pulse-dot 1.5s ease-in-out infinite" }} />)}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {smtp.map(p => (
              <SmtpCard key={p.type} provider={p} onSaved={load} onDeleted={load} />
            ))}
          </div>
        )}

        <div style={{ marginTop: "10px", padding: "10px 14px", background: `${C.accent}08`, border: `1px solid ${C.accent}20`, borderRadius: "6px", fontSize: "11px", color: C.txMuted, lineHeight: 1.6 }}>
          <strong style={{ color: C.txSecondary }}>How it works:</strong> Save one or more providers. Only the first one with a passing test is used for outbound email (alerts, password resets, test emails). Fallback order: Resend → Brevo → Gmail → Mailgun.
        </div>
      </div>

      {/* Other integrations */}
      <div>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "10px" }}>
          <AlertCircle size={13} style={{ color: C.txMuted }} />
          <span style={{ fontSize: "12px", fontWeight: 700, color: C.txSecondary, textTransform: "uppercase", letterSpacing: "0.07em" }}>Alerting & Ticketing</span>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))", gap: "8px" }}>
          {other.map(item => <OtherCard key={item.type} item={item} />)}
        </div>
      </div>

    </div>
  );
}
