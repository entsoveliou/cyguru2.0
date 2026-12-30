"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Eye, EyeOff, Loader2, Lock, AlertCircle } from "lucide-react";
import { useAuthStore } from "@/store/auth";
import { api } from "@/lib/api";

const C = { bg:"#090E18",card:"#0D1421",border:"#243247",accent:"#3B82F6",critical:"#EF4444",healthy:"#22C55E",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

export default function LoginPage() {
  const router = useRouter();
  const { setUser, setLoading } = useAuthStore();
  const [email, setEmail]       = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw]     = useState(false);
  const [mfaStep, setMfaStep]   = useState(false);
  const [mfaCode, setMfaCode]   = useState("");
  const [loading, setLoadingLocal] = useState(false);
  const [error, setError]        = useState("");

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoadingLocal(true);
    try {
      const res = await api.post<{ access_token:string; mfa_required?:boolean }>("/auth/login", { email, password });
      if (res.mfa_required) { setMfaStep(true); setLoadingLocal(false); return; }
      localStorage.setItem("access_token", res.access_token);
      const user = await api.get<{ id:string;email:string;full_name:string;role:"SUPER_ADMIN"|"ORG_ADMIN"|"ORG_ANALYST"|"ORG_VIEWER";organization_id:string|null;mfa_enabled:boolean }>("/auth/me");
      setUser(user);
      setLoading(false);
      router.push("/overview");
    } catch {
      setError("Invalid credentials. Please try again.");
      setLoadingLocal(false);
    }
  }

  async function handleMfa(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoadingLocal(true);
    try {
      const res = await api.post<{ access_token:string }>("/auth/mfa/verify", { email, code: mfaCode });
      localStorage.setItem("access_token", res.access_token);
      const user = await api.get<{ id:string;email:string;full_name:string;role:"SUPER_ADMIN"|"ORG_ADMIN"|"ORG_ANALYST"|"ORG_VIEWER";organization_id:string|null;mfa_enabled:boolean }>("/auth/me");
      setUser(user);
      setLoading(false);
      router.push("/overview");
    } catch {
      setError("Invalid MFA code.");
      setLoadingLocal(false);
    }
  }

  return (
    <div style={{ minHeight:"100vh",background:C.bg,display:"flex",alignItems:"center",justifyContent:"center",padding:"20px",position:"relative",overflow:"hidden" }}>
      {/* Ambient glow */}
      <div style={{ position:"fixed",top:"-200px",left:"50%",transform:"translateX(-50%)",width:"600px",height:"400px",background:"radial-gradient(circle,rgba(59,130,246,0.08) 0%,transparent 70%)",pointerEvents:"none" }}/>

      <div style={{ width:"100%",maxWidth:"360px",zIndex:1 }}>
        {/* Logo */}
        <div style={{ textAlign:"center",marginBottom:"28px" }}>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logo-white.png" alt="Cyguru" style={{ height:"52px",width:"auto",display:"block",margin:"0 auto 12px",filter:"drop-shadow(0 0 14px rgba(59,130,246,0.35))" }} />
          <div style={{ fontSize:"11px",color:C.txMuted }}>Enterprise SOC Management Platform</div>
        </div>

        {/* Card */}
        <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",padding:"28px 24px" }}>
          <div style={{ marginBottom:"20px" }}>
            <div style={{ fontSize:"15px",fontWeight:700,color:C.txPrimary }}>{mfaStep?"Two-Factor Authentication":"Sign In"}</div>
            <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"3px" }}>
              {mfaStep?"Enter the 6-digit code from your authenticator app":"Use your credentials to access the SOC platform"}
            </div>
          </div>

          {error && (
            <div style={{ display:"flex",alignItems:"center",gap:"7px",background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 12px",marginBottom:"14px",fontSize:"12px",color:C.critical }}>
              <AlertCircle size={13}/>{error}
            </div>
          )}

          {!mfaStep ? (
            <form onSubmit={handleLogin} style={{ display:"flex",flexDirection:"column",gap:"12px" }}>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Email Address</label>
                <input type="email" value={email} onChange={e=>setEmail(e.target.value)} required autoComplete="username"
                  placeholder="you@company.com"
                  style={{ width:"100%",background:"#182438",border:"1px solid #243247",borderRadius:"6px",padding:"9px 12px",fontSize:"13px",color:C.txPrimary,outline:"none",fontFamily:"inherit",boxSizing:"border-box" }}
                  onFocus={e=>e.target.style.borderColor=C.accent} onBlur={e=>e.target.style.borderColor="#243247"}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Password</label>
                <div style={{ position:"relative" }}>
                  <input type={showPw?"text":"password"} value={password} onChange={e=>setPassword(e.target.value)} required autoComplete="current-password"
                    placeholder="••••••••"
                    style={{ width:"100%",background:"#182438",border:"1px solid #243247",borderRadius:"6px",padding:"9px 36px 9px 12px",fontSize:"13px",color:C.txPrimary,outline:"none",fontFamily:"inherit",boxSizing:"border-box" }}
                    onFocus={e=>e.target.style.borderColor=C.accent} onBlur={e=>e.target.style.borderColor="#243247"}/>
                  <button type="button" onClick={()=>setShowPw(v=>!v)}
                    style={{ position:"absolute",right:"10px",top:"50%",transform:"translateY(-50%)",background:"transparent",border:"none",cursor:"pointer",color:C.txMuted,padding:"2px",display:"flex" }}>
                    {showPw?<EyeOff size={14}/>:<Eye size={14}/>}
                  </button>
                </div>
              </div>
              <button type="submit" disabled={loading}
                style={{ display:"flex",alignItems:"center",justifyContent:"center",gap:"7px",width:"100%",padding:"10px",background:loading?"#1D4ED8":C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"13px",fontWeight:700,cursor:loading?"not-allowed":"pointer",fontFamily:"inherit",marginTop:"4px",transition:"background 0.2s" }}>
                {loading?<><Loader2 size={14} style={{ animation:"spin 1s linear infinite" }}/> Signing in…</>:<><Lock size={13}/> Sign In</>}
              </button>
            </form>
          ) : (
            <form onSubmit={handleMfa} style={{ display:"flex",flexDirection:"column",gap:"12px" }}>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Authentication Code</label>
                <input type="text" value={mfaCode} onChange={e=>setMfaCode(e.target.value.replace(/\D/g,"").slice(0,6))} required maxLength={6}
                  placeholder="000000" inputMode="numeric"
                  style={{ width:"100%",background:"#182438",border:"1px solid #243247",borderRadius:"6px",padding:"10px 12px",fontSize:"22px",color:C.txPrimary,outline:"none",fontFamily:"monospace",letterSpacing:"0.3em",textAlign:"center",boxSizing:"border-box" }}
                  onFocus={e=>e.target.style.borderColor=C.accent} onBlur={e=>e.target.style.borderColor="#243247"}/>
              </div>
              <button type="submit" disabled={loading||mfaCode.length<6}
                style={{ display:"flex",alignItems:"center",justifyContent:"center",gap:"7px",width:"100%",padding:"10px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"13px",fontWeight:700,cursor:(loading||mfaCode.length<6)?"not-allowed":"pointer",fontFamily:"inherit",opacity:(loading||mfaCode.length<6)?0.6:1 }}>
                {loading?<><Loader2 size={14} style={{ animation:"spin 1s linear infinite" }}/> Verifying…</>:"Verify Code"}
              </button>
              <button type="button" onClick={()=>{setMfaStep(false);setMfaCode("");setError("");}}
                style={{ background:"transparent",border:"none",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
                ← Back to login
              </button>
            </form>
          )}
        </div>

        <p style={{ textAlign:"center",fontSize:"10px",color:C.txMuted,marginTop:"16px" }}>
          Protected by Cyguru RBAC · All access logged
        </p>
      </div>
    </div>
  );
}
