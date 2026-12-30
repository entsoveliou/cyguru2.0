"use client";

import { useEffect, useState, useCallback } from "react";
import { Mail, Send, Trash2, RefreshCw, ExternalLink, CheckCircle, AlertCircle, Info, X, ChevronRight, Eye } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",healthy:"#22C55E",accent:"#3B82F6",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface EmailStatus {
  mode: "mailpit" | "relay";
  host: string; port: number; sender: string; tls: boolean;
  username_set: boolean; configured: boolean;
  relay_presets: Record<string, RelayPreset>;
  env_vars: Record<string, string>;
}
interface RelayPreset {
  name: string; host: string; port: number; tls: boolean;
  username: string; password_hint: string; free_tier: string; signup_url: string;
}
interface MailMessage {
  ID: string; Subject: string;
  From: { Address: string; Name: string };
  To: { Address: string; Name: string }[];
  Created: string; Size: number; Snippet: string; Read: boolean;
}
interface InboxData { messages: MailMessage[]; total: number; mode: string; note?: string; error?: string; }
interface MessageDetail { ID: string; Subject: string; HTML: string; Text: string; From: { Address: string }; To: { Address: string }[]; }

function Badge({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span style={{ display:"inline-flex",alignItems:"center",gap:"4px",padding:"2px 8px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:ok?`${C.healthy}1a`:`${C.high}1a`,color:ok?C.healthy:C.high,border:`1px solid ${ok?C.healthy:C.high}30` }}>
      {ok ? <CheckCircle size={9}/> : <AlertCircle size={9}/>} {label}
    </span>
  );
}

function StatusCard({ status }: { status: EmailStatus }) {
  const isMailpit = status.mode === "mailpit";
  return (
    <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",overflow:"hidden" }}>
      <div style={{ padding:"12px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",alignItems:"center",gap:"10px",justifyContent:"space-between" }}>
        <div style={{ display:"flex",alignItems:"center",gap:"8px" }}>
          <Mail size={14} style={{ color:C.accent }}/>
          <span style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>SMTP Configuration</span>
        </div>
        <Badge ok={!isMailpit && status.configured} label={isMailpit ? "Dev Mode (Mailpit)" : status.configured ? "Relay Active" : "Relay Unconfigured"} />
      </div>
      <div style={{ padding:"14px 16px",display:"grid",gridTemplateColumns:"repeat(auto-fit,minmax(180px,1fr))",gap:"12px" }}>
        {[
          ["Host", `${status.host}:${status.port}`],
          ["Sender", status.sender],
          ["TLS", status.tls ? "Enabled" : "Disabled"],
          ["Auth", status.username_set ? "Configured" : "None (dev)"],
        ].map(([k,v]) => (
          <div key={k}>
            <div style={{ fontSize:"10px",color:C.txMuted,fontWeight:600,marginBottom:"2px" }}>{k}</div>
            <div style={{ fontSize:"12px",color:C.txPrimary,fontFamily:"monospace" }}>{v}</div>
          </div>
        ))}
      </div>
      {isMailpit && (
        <div style={{ margin:"0 16px 14px",background:"#3B82F608",border:"1px solid #3B82F620",borderRadius:"6px",padding:"10px 12px",fontSize:"11px",color:C.txMuted,display:"flex",alignItems:"flex-start",gap:"8px" }}>
          <Info size={12} style={{ color:C.accent,flexShrink:0,marginTop:"1px" }}/>
          <span>Mailpit captures emails locally — they appear in the inbox below but are <b style={{ color:C.txSecondary }}>not delivered</b> to real addresses. Configure a relay for real delivery.</span>
        </div>
      )}
    </div>
  );
}

function RelaySetup({ presets }: { preset?: string; presets: Record<string, RelayPreset> }) {
  const [selected, setSelected] = useState<string>("resend");
  const p = presets[selected];
  if (!p) return null;
  const lines = [
    `SMTP_HOST=${p.host}`,
    `SMTP_PORT=${p.port}`,
    `SMTP_USERNAME=${p.username}`,
    `SMTP_PASSWORD=<your-api-key>`,
    `SMTP_TLS=true`,
    `SMTP_SENDER=no-reply@yourdomain.com`,
  ];
  return (
    <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",overflow:"hidden" }}>
      <div style={{ padding:"12px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",alignItems:"center",gap:"8px" }}>
        <ChevronRight size={14} style={{ color:C.accent }}/>
        <span style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>Free SMTP Relay Setup</span>
      </div>
      <div style={{ padding:"14px 16px",display:"flex",flexDirection:"column",gap:"12px" }}>
        <div style={{ display:"flex",gap:"6px",flexWrap:"wrap" }}>
          {Object.entries(presets).map(([k, pr]) => (
            <button key={k} onClick={() => setSelected(k)}
              style={{ padding:"5px 12px",borderRadius:"5px",border:`1px solid ${selected===k?C.accent:C.border}`,background:selected===k?`${C.accent}18`:"transparent",color:selected===k?C.accent:C.txMuted,fontSize:"11px",fontWeight:selected===k?700:400,cursor:"pointer",fontFamily:"inherit" }}>
              {pr.name}
            </button>
          ))}
        </div>
        <div style={{ background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",padding:"12px",display:"flex",flexDirection:"column",gap:"8px" }}>
          <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center" }}>
            <span style={{ fontSize:"12px",fontWeight:600,color:C.txPrimary }}>{p.name}</span>
            <span style={{ fontSize:"10px",color:C.healthy,fontWeight:600 }}>Free: {p.free_tier}</span>
          </div>
          <div style={{ fontSize:"11px",color:C.txMuted }}>{p.password_hint}</div>
          <pre style={{ background:"#0D1421",border:`1px solid ${C.border}`,borderRadius:"5px",padding:"10px 12px",fontFamily:"monospace",fontSize:"11px",color:"#93C5FD",margin:0,overflowX:"auto",whiteSpace:"pre" }}>
            {lines.join("\n")}
          </pre>
          <div style={{ fontSize:"10px",color:C.txMuted }}>
            Copy these values into your <code style={{ color:C.accent }}>.env</code> file, then run <code style={{ color:C.accent }}>docker compose up -d backend</code> to apply.
          </div>
          <a href={p.signup_url} target="_blank" rel="noreferrer"
            style={{ display:"inline-flex",alignItems:"center",gap:"5px",fontSize:"11px",color:C.accent,textDecoration:"none",fontWeight:600 }}>
            Sign up for {p.name} <ExternalLink size={10}/>
          </a>
        </div>
      </div>
    </div>
  );
}

function EmailPreviewModal({ msgId, onClose }: { msgId: string; onClose: () => void }) {
  const [msg, setMsg] = useState<MessageDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<"html"|"text">("html");
  useEffect(() => {
    api.get<MessageDetail>(`/email/inbox/${msgId}`)
      .then(d => { setMsg(d); setLoading(false); })
      .catch(() => setLoading(false));
  }, [msgId]);
  return (
    <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.65)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }} onClick={onClose}>
      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"700px",maxWidth:"95vw",maxHeight:"85vh",display:"flex",flexDirection:"column" }} onClick={e=>e.stopPropagation()}>
        <div style={{ padding:"12px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
          <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,flex:1,minWidth:0,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" }}>
            {loading ? "Loading…" : msg?.Subject ?? "No subject"}
          </div>
          <div style={{ display:"flex",gap:"8px",alignItems:"center",flexShrink:0,marginLeft:"12px" }}>
            {["html","text"].map(t=>(
              <button key={t} onClick={()=>setTab(t as "html"|"text")}
                style={{ padding:"3px 10px",borderRadius:"4px",border:`1px solid ${tab===t?C.accent:C.border}`,background:tab===t?`${C.accent}18`:"transparent",color:tab===t?C.accent:C.txMuted,fontSize:"10px",cursor:"pointer",fontFamily:"inherit" }}>
                {t.toUpperCase()}
              </button>
            ))}
            <button onClick={onClose} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
          </div>
        </div>
        {msg && (
          <div style={{ padding:"10px 16px",borderBottom:`1px solid ${C.border}`,fontSize:"11px",color:C.txMuted,display:"flex",gap:"16px",flexWrap:"wrap" }}>
            <span><b style={{ color:C.txSecondary }}>From:</b> {msg.From?.Address}</span>
            <span><b style={{ color:C.txSecondary }}>To:</b> {msg.To?.map(t=>t.Address).join(", ")}</span>
          </div>
        )}
        <div style={{ flex:1,overflow:"auto",padding:"0" }}>
          {loading ? (
            <div style={{ padding:"32px",textAlign:"center",color:C.txMuted,fontSize:"12px" }}>Loading message…</div>
          ) : msg ? (
            tab === "html" ? (
              <iframe
                srcDoc={msg.HTML || `<pre style="font-family:monospace;padding:16px;color:#94A3B8">${msg.Text || "(empty)"}</pre>`}
                style={{ width:"100%",height:"100%",minHeight:"400px",border:"none",background:"#fff" }}
                sandbox="allow-same-origin"
              />
            ) : (
              <pre style={{ padding:"16px",fontFamily:"monospace",fontSize:"11px",color:C.txSecondary,margin:0,whiteSpace:"pre-wrap",wordBreak:"break-word" }}>
                {msg.Text || "(no plain-text body)"}
              </pre>
            )
          ) : (
            <div style={{ padding:"32px",textAlign:"center",color:C.critical,fontSize:"12px" }}>Failed to load message</div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function NotificationsPage() {
  const [status, setStatus]       = useState<EmailStatus | null>(null);
  const [inbox, setInbox]         = useState<InboxData | null>(null);
  const [loading, setLoading]     = useState(true);
  const [sending, setSending]     = useState(false);
  const [testTo, setTestTo]       = useState("");
  const [testResult, setTestResult] = useState<{ok?:boolean;msg?:string}|null>(null);
  const [preview, setPreview]     = useState<string | null>(null);
  const [deleting, setDeleting]   = useState<string | null>(null);
  const [tab, setTab]             = useState<"inbox"|"relay">("inbox");

  const load = useCallback(async () => {
    setLoading(true);
    const [s, i] = await Promise.all([
      api.get<EmailStatus>("/email/status").catch(() => null),
      api.get<InboxData>("/email/inbox").catch(() => null),
    ]);
    setStatus(s);
    setInbox(i);
    setLoading(false);
  }, []);

  useEffect(() => { load(); }, [load]);

  async function sendTest(e: React.FormEvent) {
    e.preventDefault();
    if (!testTo.trim()) return;
    setSending(true); setTestResult(null);
    try {
      await api.post("/email/test", { to: testTo.trim() });
      setTestResult({ ok: true, msg: `Test email sent to ${testTo}` });
      load();
    } catch(err) {
      setTestResult({ ok: false, msg: (err as Error).message });
    }
    setSending(false);
  }

  async function deleteMsg(id: string) {
    setDeleting(id);
    try {
      await api.delete(`/email/inbox/${id}`);
      setInbox(prev => prev ? { ...prev, messages: prev.messages.filter(m => m.ID !== id), total: prev.total - 1 } : prev);
    } catch {}
    setDeleting(null);
  }

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px",maxWidth:"900px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Notifications & Email</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>
            {status ? (status.mode === "mailpit" ? "Dev mode — capturing emails locally via Mailpit" : `Relay active via ${status.host}`) : "SMTP configuration and inbox"}
          </p>
        </div>
        <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      {/* Status card */}
      {status && <StatusCard status={status} />}

      {/* Tabs */}
      <div style={{ display:"flex",gap:"4px",borderBottom:`1px solid ${C.border}`,paddingBottom:"1px" }}>
        {[["inbox","Inbox"], ["relay","Relay Setup"]] .map(([key,label]) => (
          <button key={key} onClick={()=>setTab(key as "inbox"|"relay")}
            style={{ padding:"7px 16px",borderRadius:"5px 5px 0 0",border:`1px solid ${tab===key?C.border:"transparent"}`,borderBottom:tab===key?`1px solid ${C.card}`:"transparent",background:tab===key?C.card:"transparent",color:tab===key?C.txPrimary:C.txMuted,fontSize:"12px",fontWeight:tab===key?600:400,cursor:"pointer",fontFamily:"inherit",marginBottom:"-1px" }}>
            {label}
            {key==="inbox" && inbox && inbox.total > 0 && (
              <span style={{ marginLeft:"6px",background:C.accent,color:"#fff",borderRadius:"10px",padding:"1px 6px",fontSize:"10px",fontWeight:700 }}>{inbox.total}</span>
            )}
          </button>
        ))}
      </div>

      {tab === "inbox" && (
        <>
          {/* Send test */}
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"14px 16px" }}>
            <div style={{ fontSize:"12px",fontWeight:700,color:C.txPrimary,marginBottom:"10px",display:"flex",alignItems:"center",gap:"6px" }}>
              <Send size={12} style={{ color:C.accent }}/> Send Test Email
            </div>
            <form onSubmit={sendTest} style={{ display:"flex",gap:"8px",alignItems:"center",flexWrap:"wrap" }}>
              <input
                value={testTo} onChange={e=>setTestTo(e.target.value)}
                placeholder="recipient@email.com"
                type="email" required
                style={{ flex:1,minWidth:"200px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"5px",padding:"7px 10px",fontSize:"12px",color:C.txPrimary,outline:"none",fontFamily:"inherit" }}
              />
              <button type="submit" disabled={sending}
                style={{ display:"flex",alignItems:"center",gap:"6px",padding:"7px 16px",background:C.accent,border:"none",borderRadius:"5px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:sending?"not-allowed":"pointer",fontFamily:"inherit",opacity:sending?0.7:1 }}>
                <Send size={11}/>{sending?"Sending…":"Send Test"}
              </button>
            </form>
            {testResult && (
              <div style={{ marginTop:"8px",padding:"7px 10px",borderRadius:"5px",fontSize:"11px",background:testResult.ok?`${C.healthy}18`:`${C.critical}18`,color:testResult.ok?C.healthy:C.critical,border:`1px solid ${testResult.ok?C.healthy:C.critical}30` }}>
                {testResult.ok ? <CheckCircle size={11} style={{ display:"inline",marginRight:"5px",verticalAlign:"middle" }}/> : <AlertCircle size={11} style={{ display:"inline",marginRight:"5px",verticalAlign:"middle" }}/>}
                {testResult.msg}
                {testResult.ok && status?.mode === "mailpit" && " — check the inbox below"}
              </div>
            )}
          </div>

          {/* Inbox */}
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",overflow:"hidden" }}>
            <div style={{ padding:"10px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
              <div style={{ fontSize:"12px",fontWeight:700,color:C.txPrimary,display:"flex",alignItems:"center",gap:"6px" }}>
                <Mail size={12} style={{ color:C.accent }}/>
                {inbox?.mode === "relay" ? "External Relay — no local inbox" : `Captured Emails${inbox ? ` (${inbox.total})` : ""}`}
              </div>
            </div>
            {loading ? (
              <div style={{ padding:"32px",textAlign:"center",color:C.txMuted,fontSize:"12px" }}>Loading…</div>
            ) : inbox?.mode === "relay" ? (
              <div style={{ padding:"32px 24px",textAlign:"center" }}>
                <CheckCircle size={28} style={{ color:C.healthy,display:"block",margin:"0 auto 10px" }}/>
                <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>Relay Mode Active</div>
                <div style={{ fontSize:"12px",color:C.txMuted,maxWidth:"360px",margin:"0 auto",lineHeight:1.6 }}>
                  Emails are sent directly to recipients via <b style={{ color:C.txSecondary }}>{status?.host}</b>. No local inbox.
                </div>
              </div>
            ) : !inbox?.messages?.length ? (
              <div style={{ padding:"48px 24px",textAlign:"center" }}>
                <Mail size={28} style={{ color:`${C.accent}60`,display:"block",margin:"0 auto 10px" }}/>
                <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>No Emails Captured</div>
                <div style={{ fontSize:"12px",color:C.txMuted }}>Send a test email above to verify SMTP is working.</div>
              </div>
            ) : (
              <table className="tbl">
                <thead>
                  <tr><th>Subject</th><th>From</th><th>To</th><th>Received</th><th style={{ width:"70px" }}></th></tr>
                </thead>
                <tbody>
                  {inbox.messages.map(m => (
                    <tr key={m.ID} style={{ opacity: deleting === m.ID ? 0.4 : 1 }}>
                      <td>
                        <button onClick={()=>setPreview(m.ID)}
                          style={{ background:"transparent",border:"none",cursor:"pointer",textAlign:"left",color:m.Read?C.txMuted:C.txPrimary,fontSize:"11px",fontWeight:m.Read?400:600,padding:0,fontFamily:"inherit",display:"flex",alignItems:"center",gap:"5px" }}>
                          {!m.Read && <span style={{ width:"5px",height:"5px",borderRadius:"50%",background:C.accent,display:"inline-block",flexShrink:0 }}/>}
                          {m.Subject || "(no subject)"}
                        </button>
                        {m.Snippet && <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"2px",maxWidth:"260px",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" }}>{m.Snippet}</div>}
                      </td>
                      <td><span style={{ fontSize:"11px",color:C.txSecondary,fontFamily:"monospace" }}>{m.From?.Address}</span></td>
                      <td><span style={{ fontSize:"11px",color:C.txSecondary,fontFamily:"monospace" }}>{m.To?.map(t=>t.Address).join(", ")}</span></td>
                      <td><span style={{ fontSize:"10px",color:C.txMuted,whiteSpace:"nowrap" }}>{new Date(m.Created).toLocaleString()}</span></td>
                      <td>
                        <div style={{ display:"flex",gap:"4px",justifyContent:"flex-end" }}>
                          <button onClick={()=>setPreview(m.ID)} title="Preview"
                            style={{ background:"transparent",border:`1px solid ${C.border}`,borderRadius:"4px",padding:"3px 6px",cursor:"pointer",color:C.txMuted }}>
                            <Eye size={11}/>
                          </button>
                          <button onClick={()=>deleteMsg(m.ID)} title="Delete" disabled={deleting===m.ID}
                            style={{ background:"transparent",border:`1px solid ${C.border}`,borderRadius:"4px",padding:"3px 6px",cursor:"pointer",color:C.txMuted }}>
                            <Trash2 size={11}/>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {inbox?.note && <div style={{ fontSize:"11px",color:C.txMuted,fontStyle:"italic",paddingLeft:"4px" }}>{inbox.note}</div>}
        </>
      )}

      {tab === "relay" && status && (
        <RelaySetup presets={status.relay_presets} />
      )}

      {preview && <EmailPreviewModal msgId={preview} onClose={()=>setPreview(null)} />}
    </div>
  );
}
