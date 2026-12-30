"use client";

import { useEffect, useState } from "react";
import { Radar, Zap, AlertTriangle, Plus, Trash2, X, RefreshCw } from "lucide-react";
import { api } from "@/lib/api";

const C = { bg:"#090E18",card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface Blacklist { id:string; rule_id:string; reason:string; expires_at:string|null; created_at:string; }

function inp(extra?: React.CSSProperties): React.CSSProperties {
  return { background:"#182438",border:"1px solid #243247",borderRadius:"5px",padding:"8px 10px",fontSize:"12px",color:"#E5E7EB",outline:"none",fontFamily:"inherit",width:"100%",boxSizing:"border-box",...extra };
}

export default function ThreatDetectionPage() {
  const [list, setList]           = useState<Blacklist[]>([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [showModal, setShowModal] = useState(false);
  const [saving, setSaving]       = useState(false);
  const [formErr, setFormErr]     = useState("");
  const [confirmDel, setConfirmDel] = useState<string|null>(null);

  const [form, setForm] = useState({ rule_id:"", reason:"", expires_at:"" });

  function load() {
    setLoading(true); setError("");
    api.get<Blacklist[]>("/alerts/blacklist")
      .then(d => { setList(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }

  useEffect(() => { load(); }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault(); setFormErr(""); setSaving(true);
    try {
      const body: Record<string,string|null> = { rule_id:form.rule_id, reason:form.reason, expires_at:form.expires_at||null };
      await api.post("/alerts/blacklist", body);
      setShowModal(false); setForm({ rule_id:"", reason:"", expires_at:"" }); load();
    } catch(err: unknown) { setFormErr((err as Error).message); }
    setSaving(false);
  }

  async function remove(id: string) {
    try { await api.delete(`/alerts/blacklist/${id}`); setConfirmDel(null); load(); }
    catch(e) { alert((e as Error).message); }
  }

  const expired = list.filter(b => b.expires_at && new Date(b.expires_at) < new Date());

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Threat Detection</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Alert blacklist — suppress noisy or false-positive rules</p>
        </div>
        <div style={{ display:"flex",gap:"8px" }}>
          <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
            <RefreshCw size={12}/> Refresh
          </button>
          <button onClick={()=>setShowModal(true)} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 14px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"11px",fontWeight:600,cursor:"pointer",fontFamily:"inherit" }}>
            <Plus size={13}/> Add to Blacklist
          </button>
        </div>
      </div>

      <div style={{ display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:"10px" }}>
        {[
          { label:"Blacklisted Rules", value:list.length,   icon:<Radar size={16} style={{ color:C.accent }}/>,   bg:`${C.accent}18` },
          { label:"Active",            value:list.length-expired.length, icon:<Zap size={16} style={{ color:C.healthy }}/>, bg:`${C.healthy}18` },
          { label:"Expired",           value:expired.length,icon:<AlertTriangle size={16} style={{ color:C.txMuted }}/>, bg:"#64748B18" },
        ].map(s=>(
          <div key={s.label} style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"14px 16px",display:"flex",alignItems:"center",gap:"12px" }}>
            <div style={{ width:"34px",height:"34px",borderRadius:"8px",background:s.bg,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>{s.icon}</div>
            <div>
              <div style={{ fontSize:"22px",fontWeight:800,color:C.txPrimary,fontFamily:"monospace" }}>{loading?"…":s.value}</div>
              <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"1px" }}>{s.label}</div>
            </div>
          </div>
        ))}
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        <div style={{ padding:"12px 14px",borderBottom:`1px solid ${C.border}`,fontSize:"13px",fontWeight:700,color:C.txPrimary }}>
          Blacklisted Rules <span style={{ color:C.txMuted,fontWeight:400 }}>({list.length})</span>
        </div>
        {loading ? (
          <div style={{ padding:"20px 14px",display:"flex",flexDirection:"column",gap:"8px" }}>
            {[1,2,3].map(i=><div key={i} style={{ height:"36px",borderRadius:"4px",background:"#182438",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}
          </div>
        ) : list.length===0 ? (
          <div style={{ padding:"48px",textAlign:"center" }}>
            <Radar size={32} style={{ color:`${C.accent}60`,display:"block",margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>Blacklist is Empty</div>
            <div style={{ fontSize:"12px",color:C.txMuted,lineHeight:1.6 }}>
              Add rule IDs to suppress noisy or false-positive Wazuh alerts.
            </div>
          </div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead><tr><th>Rule ID</th><th>Reason</th><th>Expires</th><th>Created</th><th>Actions</th></tr></thead>
              <tbody>
                {list.map(b => {
                  const isExpired = b.expires_at && new Date(b.expires_at) < new Date();
                  return (
                    <tr key={b.id} style={{ opacity:isExpired?0.5:1 }}>
                      <td><span style={{ fontFamily:"monospace",fontSize:"12px",fontWeight:700,color:C.accent }}>{b.rule_id}</span></td>
                      <td><span style={{ fontSize:"11px",color:C.txSecondary }}>{b.reason}</span></td>
                      <td>
                        {b.expires_at ? (
                          <span style={{ fontFamily:"monospace",fontSize:"10px",color:isExpired?C.critical:C.txMuted }}>
                            {isExpired?"Expired — ":""}{new Date(b.expires_at).toLocaleDateString()}
                          </span>
                        ) : <span style={{ fontSize:"10px",color:C.txMuted }}>Never</span>}
                      </td>
                      <td><span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted }}>{new Date(b.created_at).toLocaleDateString()}</span></td>
                      <td>
                        <button onClick={()=>setConfirmDel(b.id)} style={{ padding:"3px 8px",borderRadius:"4px",border:`1px solid ${C.critical}40`,background:"transparent",color:C.critical,fontSize:"10px",cursor:"pointer",fontFamily:"inherit",display:"flex",alignItems:"center",gap:"4px" }}>
                          <Trash2 size={10}/> Remove
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add Modal */}
      {showModal && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"400px",maxWidth:"95vw" }}>
            <div style={{ padding:"16px 18px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>Add Rule to Blacklist</div>
              <button onClick={()=>setShowModal(false)} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
            </div>
            <form onSubmit={create} style={{ padding:"18px",display:"flex",flexDirection:"column",gap:"12px" }}>
              {formErr && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"5px",padding:"8px 10px",fontSize:"11px",color:C.critical }}>{formErr}</div>}
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Wazuh Rule ID *</label>
                <input required value={form.rule_id} onChange={e=>setForm(f=>({...f,rule_id:e.target.value}))} placeholder="100200" style={inp({fontFamily:"monospace"})}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Reason *</label>
                <input required value={form.reason} onChange={e=>setForm(f=>({...f,reason:e.target.value}))} placeholder="False positive — scheduled scan" style={inp()}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Expires At <span style={{ fontWeight:400 }}>(optional)</span></label>
                <input type="datetime-local" value={form.expires_at} onChange={e=>setForm(f=>({...f,expires_at:e.target.value}))} style={inp()}/>
              </div>
              <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end",marginTop:"4px" }}>
                <button type="button" onClick={()=>setShowModal(false)} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
                <button type="submit" disabled={saving} style={{ padding:"8px 16px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit",opacity:saving?0.7:1 }}>
                  {saving?"Adding…":"Add Rule"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete confirmation */}
      {confirmDel && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"360px",padding:"24px" }}>
            <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary,marginBottom:"8px" }}>Remove from Blacklist?</div>
            <div style={{ fontSize:"12px",color:C.txMuted,marginBottom:"16px" }}>This rule will start firing again immediately.</div>
            <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end" }}>
              <button onClick={()=>setConfirmDel(null)} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
              <button onClick={()=>remove(confirmDel)} style={{ padding:"8px 16px",background:C.critical,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit" }}>Remove</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
