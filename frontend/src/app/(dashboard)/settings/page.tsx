"use client";

import { useState } from "react";
import { User, Shield, Bell, Key, Save, Eye, EyeOff, X, QrCode, Loader2, Palette } from "lucide-react";
import { useAuthStore } from "@/store/auth";
import { useThemeStore, ACCENT_COLORS, type AccentKey } from "@/store/theme";
import { api } from "@/lib/api";

const C = { bg:"#090E18",card:"#131D2D",secondary:"#182438",border:"#243247",healthy:"#22C55E",accent:"#3B82F6",critical:"#EF4444",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

function Toggle({ on, onChange }: { on:boolean; onChange:(v:boolean)=>void }) {
  return (
    <button onClick={()=>onChange(!on)} style={{ width:"36px",height:"20px",borderRadius:"10px",border:"none",cursor:"pointer",background:on?C.accent:"#2D3E55",position:"relative",padding:0,transition:"background 0.2s",flexShrink:0 }}>
      <span style={{ display:"block",width:"14px",height:"14px",borderRadius:"50%",background:"#fff",position:"absolute",top:"3px",left:on?"19px":"3px",transition:"left 0.2s" }}/>
    </button>
  );
}

function Section({ icon, title, subtitle, children }: { icon:React.ReactNode; title:string; subtitle:string; children:React.ReactNode }) {
  return (
    <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
      <div style={{ padding:"14px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",alignItems:"center",gap:"10px" }}>
        <div style={{ width:"32px",height:"32px",borderRadius:"7px",background:`${C.accent}1a`,border:`1px solid ${C.accent}25`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>{icon}</div>
        <div>
          <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>{title}</div>
          <div style={{ fontSize:"10px",color:C.txMuted }}>{subtitle}</div>
        </div>
      </div>
      <div style={{ padding:"16px" }}>{children}</div>
    </div>
  );
}

function inp(extra?: React.CSSProperties): React.CSSProperties {
  return { background:"#182438",border:"1px solid #243247",borderRadius:"5px",padding:"8px 10px",fontSize:"12px",color:"#E5E7EB",outline:"none",fontFamily:"inherit",width:"100%",boxSizing:"border-box",...extra };
}

export default function SettingsPage() {
  const { user, setUser } = useAuthStore();
  const { accent, setAccent } = useThemeStore();
  const [name, setName]   = useState(user?.full_name ?? "");

  const [nameSaving, setNameSaving]   = useState(false);
  const [nameMsg, setNameMsg]         = useState("");

  const [showPwModal, setShowPwModal] = useState(false);
  const [pwForm, setPwForm]           = useState({ current:"", next:"", confirm:"" });
  const [pwSaving, setPwSaving]       = useState(false);
  const [pwErr, setPwErr]             = useState("");
  const [pwMsg, setPwMsg]             = useState("");
  const [showCur, setShowCur]         = useState(false);
  const [showNext, setShowNext]       = useState(false);

  const [mfaModal, setMfaModal]       = useState<"setup"|"disable"|null>(null);
  const [mfaStep, setMfaStep]         = useState<"qr"|"verify">("qr");
  const [mfaSecret, setMfaSecret]     = useState("");
  const [mfaQr, setMfaQr]            = useState("");
  const [mfaCode, setMfaCode]         = useState("");
  const [mfaErr, setMfaErr]           = useState("");
  const [mfaSaving, setMfaSaving]     = useState(false);

  const [notifs, setNotifs] = useState({ critical:true,high:true,medium:false,digest:true,slack:false });

  async function saveName() {
    setNameSaving(true); setNameMsg("");
    try {
      await api.patch("/auth/me", { full_name: name });
      if (user) setUser({ ...user, full_name: name });
      setNameMsg("Saved!");
    } catch(e) { setNameMsg((e as Error).message); }
    setNameSaving(false);
    setTimeout(()=>setNameMsg(""),3000);
  }

  async function changePassword(e: React.FormEvent) {
    e.preventDefault(); setPwErr(""); setPwSaving(true);
    if (pwForm.next !== pwForm.confirm) { setPwErr("Passwords don't match."); setPwSaving(false); return; }
    try {
      await api.post("/auth/change-password", { current_password:pwForm.current, new_password:pwForm.next });
      setPwMsg("Password changed successfully."); setShowPwModal(false);
      setPwForm({ current:"", next:"", confirm:"" });
    } catch(e) { setPwErr((e as Error).message); }
    setPwSaving(false);
  }

  async function startMfaSetup() {
    setMfaModal("setup"); setMfaStep("qr"); setMfaErr(""); setMfaCode("");
    setMfaSaving(true);
    try {
      const r = await api.post<{ secret:string; qr_url:string }>("/auth/mfa/setup", {});
      setMfaSecret(r.secret); setMfaQr(r.qr_url); setMfaStep("qr");
    } catch(e) { setMfaErr((e as Error).message); }
    setMfaSaving(false);
  }

  async function verifyMfa(e: React.FormEvent) {
    e.preventDefault(); setMfaErr(""); setMfaSaving(true);
    try {
      await api.post("/auth/mfa/verify", { code: mfaCode });
      if (user) setUser({ ...user, mfa_enabled: true });
      setMfaModal(null); setMfaCode("");
    } catch(e) { setMfaErr((e as Error).message); }
    setMfaSaving(false);
  }

  async function disableMfa(e: React.FormEvent) {
    e.preventDefault(); setMfaErr(""); setMfaSaving(true);
    try {
      await api.post("/auth/mfa/disable", { code: mfaCode });
      if (user) setUser({ ...user, mfa_enabled: false });
      setMfaModal(null); setMfaCode("");
    } catch(e) { setMfaErr((e as Error).message); }
    setMfaSaving(false);
  }

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px",maxWidth:"740px" }}>
      <div>
        <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Settings</h1>
        <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Account preferences, security, and notifications</p>
      </div>

      {pwMsg && <div style={{ background:"#22C55E1a",border:"1px solid #22C55E40",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.healthy }}>{pwMsg}</div>}

      {/* Appearance */}
      <Section icon={<Palette size={15} style={{ color:C.accent }}/>} title="Appearance" subtitle="Accent colour used across the platform">
        <div style={{ display:"flex",gap:"10px",alignItems:"center",flexWrap:"wrap" }}>
          {(Object.entries(ACCENT_COLORS) as [AccentKey, { label:string; hex:string }][]).map(([key, val]) => (
            <button
              key={key}
              onClick={() => setAccent(key)}
              title={val.label}
              style={{
                width:"32px", height:"32px", borderRadius:"50%", border:"none",
                cursor:"pointer", background:val.hex, padding:0,
                outline: accent === key ? `3px solid ${val.hex}` : "3px solid transparent",
                outlineOffset:"3px", transition:"outline 0.15s, transform 0.1s",
                transform: accent === key ? "scale(1.15)" : "scale(1)",
              }}
            />
          ))}
          <span style={{ fontSize:"11px",color:C.txMuted,marginLeft:"4px" }}>
            {ACCENT_COLORS[accent].label} — applied to sidebar, buttons, and badges
          </span>
        </div>
      </Section>

      {/* Profile */}
      <Section icon={<User size={15} style={{ color:C.accent }}/>} title="My Account" subtitle="Profile information">
        <div style={{ display:"flex",alignItems:"center",gap:"14px",marginBottom:"16px",paddingBottom:"14px",borderBottom:"1px solid #1A2535" }}>
          <div style={{ width:"52px",height:"52px",borderRadius:"50%",background:`${C.accent}25`,display:"flex",alignItems:"center",justifyContent:"center",fontSize:"20px",fontWeight:800,color:C.accent,flexShrink:0 }}>
            {name.split(" ").map(n=>n[0]).join("").slice(0,2)||"?"}
          </div>
          <div>
            <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>{name}</div>
            <div style={{ fontSize:"11px",color:C.txMuted }}>{user?.email}</div>
            <div style={{ fontSize:"10px",color:C.healthy,marginTop:"2px",display:"flex",alignItems:"center",gap:"4px" }}>
              <span style={{ width:"5px",height:"5px",borderRadius:"50%",background:C.healthy,display:"inline-block" }}/> Online
            </div>
          </div>
        </div>
        <div style={{ display:"grid",gridTemplateColumns:"160px 1fr",gap:"12px",alignItems:"center",paddingBottom:"12px",borderBottom:"1px solid #1A2535",marginBottom:"12px" }}>
          <label style={{ fontSize:"11px",color:C.txMuted,fontWeight:600 }}>Full Name</label>
          <input value={name} onChange={e=>setName(e.target.value)} style={inp()}/>
        </div>
        <div style={{ display:"grid",gridTemplateColumns:"160px 1fr",gap:"12px",alignItems:"center",paddingBottom:"12px",borderBottom:"1px solid #1A2535",marginBottom:"12px" }}>
          <label style={{ fontSize:"11px",color:C.txMuted,fontWeight:600 }}>Email Address</label>
          <input value={user?.email ?? ""} readOnly style={inp({ color:"#64748B",cursor:"not-allowed",border:"1px solid #1A2535" })}/>
        </div>
        <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center" }}>
          {nameMsg && <span style={{ fontSize:"11px",color:nameMsg==="Saved!"?C.healthy:C.critical }}>{nameMsg}</span>}
          <div style={{ marginLeft:"auto" }}>
            <button onClick={saveName} disabled={nameSaving} style={{ display:"flex",alignItems:"center",gap:"6px",padding:"7px 16px",background:C.accent,border:"none",borderRadius:"5px",color:"#fff",fontSize:"11px",cursor:"pointer",fontFamily:"inherit",fontWeight:600,opacity:nameSaving?0.7:1 }}>
              <Save size={12}/>{nameSaving?"Saving…":"Save Changes"}
            </button>
          </div>
        </div>
      </Section>

      {/* Security */}
      <Section icon={<Shield size={15} style={{ color:C.accent }}/>} title="Security" subtitle="Two-factor authentication and password management">
        <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center",paddingBottom:"12px",borderBottom:"1px solid #1A2535",marginBottom:"12px" }}>
          <div>
            <div style={{ fontSize:"12px",fontWeight:600,color:C.txPrimary }}>TOTP Two-Factor Authentication</div>
            <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"2px" }}>{user?.mfa_enabled?"Enabled — authenticator app configured":"Disabled — your account is at risk"}</div>
          </div>
          <div style={{ display:"flex",alignItems:"center",gap:"8px" }}>
            <span style={{ fontSize:"10px",color:user?.mfa_enabled?C.healthy:C.critical,fontWeight:600 }}>{user?.mfa_enabled?"ON":"OFF"}</span>
            <Toggle on={user?.mfa_enabled??false} onChange={on => on ? startMfaSetup() : setMfaModal("disable")}/>
          </div>
        </div>
        <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center" }}>
          <div>
            <div style={{ fontSize:"12px",fontWeight:600,color:C.txPrimary }}>Password</div>
            <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"2px" }}>Change your login password</div>
          </div>
          <button onClick={()=>setShowPwModal(true)} style={{ padding:"6px 14px",background:"#182438",border:"1px solid #243247",borderRadius:"5px",color:C.txSecondary,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
            Change Password
          </button>
        </div>
      </Section>

      {/* Notifications */}
      <Section icon={<Bell size={15} style={{ color:C.accent }}/>} title="Notifications" subtitle="Alert thresholds and delivery channels">
        {[
          { key:"critical" as const, label:"Critical alerts",    desc:"Immediate notification for P0 incidents" },
          { key:"high"     as const, label:"High severity",      desc:"Notify on high-severity events"         },
          { key:"medium"   as const, label:"Medium severity",    desc:"Medium severity threshold alerts"       },
          { key:"digest"   as const, label:"Daily digest email", desc:"Daily summary of all security events"   },
          { key:"slack"    as const, label:"Slack notifications", desc:"Forward alerts to configured Slack workspace" },
        ].map(item=>(
          <div key={item.key} style={{ display:"flex",justifyContent:"space-between",alignItems:"center",paddingBottom:"10px",borderBottom:"1px solid #1A2535",marginBottom:"10px" }}>
            <div>
              <div style={{ fontSize:"12px",fontWeight:500,color:C.txPrimary }}>{item.label}</div>
              <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"1px" }}>{item.desc}</div>
            </div>
            <Toggle on={notifs[item.key]} onChange={v=>setNotifs(n=>({...n,[item.key]:v}))}/>
          </div>
        ))}
        <div style={{ fontSize:"11px",color:C.txMuted,fontStyle:"italic" }}>Notification delivery requires Wazuh integration.</div>
      </Section>

      {/* Change Password Modal */}
      {showPwModal && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"380px",maxWidth:"95vw" }}>
            <div style={{ padding:"16px 18px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>Change Password</div>
              <button onClick={()=>{setShowPwModal(false);setPwErr("");}} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
            </div>
            <form onSubmit={changePassword} style={{ padding:"18px",display:"flex",flexDirection:"column",gap:"12px" }}>
              {pwErr && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"5px",padding:"8px 10px",fontSize:"11px",color:C.critical }}>{pwErr}</div>}
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Current Password *</label>
                <div style={{ position:"relative" }}>
                  <input required type={showCur?"text":"password"} value={pwForm.current} onChange={e=>setPwForm(f=>({...f,current:e.target.value}))} style={inp({ paddingRight:"36px" })}/>
                  <button type="button" onClick={()=>setShowCur(v=>!v)} style={{ position:"absolute",right:"8px",top:"50%",transform:"translateY(-50%)",background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}>
                    {showCur?<EyeOff size={13}/>:<Eye size={13}/>}
                  </button>
                </div>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>New Password *</label>
                <div style={{ position:"relative" }}>
                  <input required type={showNext?"text":"password"} value={pwForm.next} onChange={e=>setPwForm(f=>({...f,next:e.target.value}))} style={inp({ paddingRight:"36px" })}/>
                  <button type="button" onClick={()=>setShowNext(v=>!v)} style={{ position:"absolute",right:"8px",top:"50%",transform:"translateY(-50%)",background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}>
                    {showNext?<EyeOff size={13}/>:<Eye size={13}/>}
                  </button>
                </div>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Confirm New Password *</label>
                <input required type="password" value={pwForm.confirm} onChange={e=>setPwForm(f=>({...f,confirm:e.target.value}))} style={inp()}/>
              </div>
              <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end",marginTop:"4px" }}>
                <button type="button" onClick={()=>{setShowPwModal(false);setPwErr("");}} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
                <button type="submit" disabled={pwSaving} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"8px 16px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit",opacity:pwSaving?0.7:1 }}>
                  {pwSaving?<><Loader2 size={12} style={{ animation:"spin 1s linear infinite" }}/>Saving…</>:<><Key size={12}/>Change Password</>}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MFA Setup Modal */}
      {mfaModal==="setup" && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"400px",maxWidth:"95vw" }}>
            <div style={{ padding:"16px 18px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>Enable Two-Factor Authentication</div>
              <button onClick={()=>setMfaModal(null)} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
            </div>
            <div style={{ padding:"18px",display:"flex",flexDirection:"column",gap:"12px" }}>
              {mfaErr && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"5px",padding:"8px 10px",fontSize:"11px",color:C.critical }}>{mfaErr}</div>}
              {mfaSaving && mfaStep==="qr" && !mfaQr ? (
                <div style={{ padding:"24px",textAlign:"center",color:C.txMuted,fontSize:"12px",display:"flex",alignItems:"center",justifyContent:"center",gap:"8px" }}>
                  <Loader2 size={14} style={{ animation:"spin 1s linear infinite" }}/> Generating QR code…
                </div>
              ) : (
                <>
                  <div style={{ textAlign:"center",padding:"8px 0" }}>
                    {mfaQr ? (
                      <img src={mfaQr} alt="MFA QR Code" style={{ width:"160px",height:"160px",border:`2px solid ${C.border}`,borderRadius:"8px",display:"block",margin:"0 auto 10px" }}/>
                    ) : (
                      <div style={{ width:"160px",height:"160px",background:"#182438",border:`1px solid ${C.border}`,borderRadius:"8px",display:"flex",alignItems:"center",justifyContent:"center",margin:"0 auto 10px" }}>
                        <QrCode size={48} style={{ color:C.txMuted }}/>
                      </div>
                    )}
                    {mfaSecret && (
                      <div style={{ background:"#182438",border:`1px solid ${C.border}`,borderRadius:"5px",padding:"8px",fontFamily:"monospace",fontSize:"12px",color:C.txPrimary,letterSpacing:"0.1em",wordBreak:"break-all" }}>{mfaSecret}</div>
                    )}
                    <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"8px" }}>Scan with Google Authenticator or Authy</div>
                  </div>
                  <form onSubmit={verifyMfa} style={{ display:"flex",flexDirection:"column",gap:"10px" }}>
                    <div>
                      <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Enter verification code *</label>
                      <input required type="text" inputMode="numeric" maxLength={6} value={mfaCode} onChange={e=>setMfaCode(e.target.value.replace(/\D/g,"").slice(0,6))}
                        placeholder="000000"
                        style={{ background:"#182438",border:"1px solid #243247",borderRadius:"5px",padding:"10px",fontSize:"20px",color:"#E5E7EB",outline:"none",fontFamily:"monospace",letterSpacing:"0.3em",textAlign:"center",width:"100%",boxSizing:"border-box" }}/>
                    </div>
                    <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end" }}>
                      <button type="button" onClick={()=>setMfaModal(null)} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
                      <button type="submit" disabled={mfaSaving||mfaCode.length<6} style={{ padding:"8px 16px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit",opacity:(mfaSaving||mfaCode.length<6)?0.6:1 }}>
                        {mfaSaving?"Verifying…":"Enable MFA"}
                      </button>
                    </div>
                  </form>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* MFA Disable Modal */}
      {mfaModal==="disable" && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"380px",maxWidth:"95vw" }}>
            <div style={{ padding:"16px 18px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>Disable Two-Factor Authentication</div>
              <button onClick={()=>setMfaModal(null)} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
            </div>
            <form onSubmit={disableMfa} style={{ padding:"18px",display:"flex",flexDirection:"column",gap:"12px" }}>
              {mfaErr && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"5px",padding:"8px 10px",fontSize:"11px",color:C.critical }}>{mfaErr}</div>}
              <div style={{ background:"#F9731618",border:"1px solid #F9731640",borderRadius:"6px",padding:"10px 12px",fontSize:"11px",color:"#F97316" }}>
                Disabling MFA reduces your account security.
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Enter current MFA code to confirm *</label>
                <input required type="text" inputMode="numeric" maxLength={6} value={mfaCode} onChange={e=>setMfaCode(e.target.value.replace(/\D/g,"").slice(0,6))}
                  placeholder="000000"
                  style={{ background:"#182438",border:"1px solid #243247",borderRadius:"5px",padding:"10px",fontSize:"20px",color:"#E5E7EB",outline:"none",fontFamily:"monospace",letterSpacing:"0.3em",textAlign:"center",width:"100%",boxSizing:"border-box" }}/>
              </div>
              <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end" }}>
                <button type="button" onClick={()=>setMfaModal(null)} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
                <button type="submit" disabled={mfaSaving||mfaCode.length<6} style={{ padding:"8px 16px",background:C.critical,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit",opacity:(mfaSaving||mfaCode.length<6)?0.6:1 }}>
                  {mfaSaving?"Disabling…":"Disable MFA"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
