"use client";

import { useEffect, useState } from "react";
import { Building2, Plus, X, ChevronDown, RefreshCw, Pencil } from "lucide-react";
import { api } from "@/lib/api";

const C = { bg:"#090E18",card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface Org     { id:string; name:string; slug:string; is_active:boolean; created_at:string; wazuh_manager_id:string|null; }
interface Manager { id:string; name:string; internal_ip:string; external_ip:string|null; opensearch_ip:string; api_port:number; created_at:string; }

function inp(extra?: React.CSSProperties): React.CSSProperties {
  return { background:"#182438",border:"1px solid #243247",borderRadius:"5px",padding:"8px 10px",fontSize:"12px",color:"#E5E7EB",outline:"none",fontFamily:"inherit",width:"100%",boxSizing:"border-box",...extra };
}

const EMPTY_WFORM = { name:"", internal_ip:"", external_ip:"", opensearch_ip:"", api_port:"55000", opensearch_port:"9200", api_username:"wazuh-wui", api_password:"", opensearch_username:"admin", opensearch_password:"" };

export default function OrganizationsPage() {
  const [orgs, setOrgs]           = useState<Org[]>([]);
  const [managers, setManagers]   = useState<Manager[]>([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [showModal, setShowModal]       = useState(false);
  const [showWazuhModal, setShowWazuhModal] = useState(false);
  const [editManager, setEditManager]   = useState<Manager|null>(null);
  const [expanded, setExpanded]         = useState<string|null>(null);
  const [saving, setSaving]             = useState(false);
  const [formErr, setFormErr]           = useState("");

  const [form, setForm] = useState({ name:"", slug:"", wazuh_manager_id:"" });
  const [wForm, setWForm] = useState(EMPTY_WFORM);
  const [wErr, setWErr] = useState("");

  function load() {
    setLoading(true);
    Promise.all([
      api.get<Org[]>("/admin/organizations"),
      api.get<Manager[]>("/admin/wazuh-managers"),
    ]).then(([o, m]) => { setOrgs(o); setManagers(m); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }
  useEffect(() => { load(); }, []);

  async function createOrg(e: React.FormEvent) {
    e.preventDefault(); setFormErr(""); setSaving(true);
    try {
      await api.post("/admin/organizations", { name:form.name, slug:form.slug, wazuh_manager_id:form.wazuh_manager_id||null });
      setShowModal(false); setForm({ name:"", slug:"", wazuh_manager_id:"" }); load();
    } catch(err: unknown) { setFormErr((err as Error).message); }
    setSaving(false);
  }

  async function createWazuh(e: React.FormEvent) {
    e.preventDefault(); setWErr(""); setSaving(true);
    try {
      await api.post("/admin/wazuh-managers", {
        name: wForm.name, internal_ip: wForm.internal_ip, external_ip: wForm.external_ip || null,
        opensearch_ip: wForm.opensearch_ip, api_port: parseInt(wForm.api_port),
        opensearch_port: parseInt(wForm.opensearch_port), api_username: wForm.api_username,
        api_password: wForm.api_password, opensearch_username: wForm.opensearch_username,
        opensearch_password: wForm.opensearch_password,
      });
      setShowWazuhModal(false); setWForm(EMPTY_WFORM); load();
    } catch(err: unknown) { setWErr((err as Error).message); }
    setSaving(false);
  }

  async function saveEditManager(e: React.FormEvent) {
    e.preventDefault(); if (!editManager) return; setWErr(""); setSaving(true);
    try {
      const body: Record<string, string|number|null> = {
        name: wForm.name,
        internal_ip: wForm.internal_ip,
        external_ip: wForm.external_ip || null,
        opensearch_ip: wForm.opensearch_ip,
        api_port: parseInt(wForm.api_port),
        opensearch_port: parseInt(wForm.opensearch_port),
        api_username: wForm.api_username,
        opensearch_username: wForm.opensearch_username,
      };
      if (wForm.api_password)       body.api_password = wForm.api_password;
      if (wForm.opensearch_password) body.opensearch_password = wForm.opensearch_password;
      await api.patch(`/admin/wazuh-managers/${editManager.id}`, body);
      setEditManager(null); setWForm(EMPTY_WFORM); load();
    } catch(err: unknown) { setWErr((err as Error).message); }
    setSaving(false);
  }

  function openEdit(m: Manager) {
    setWErr("");
    setWForm({ name:m.name, internal_ip:m.internal_ip, external_ip:m.external_ip??"", opensearch_ip:m.opensearch_ip, api_port:String(m.api_port), opensearch_port:"9200", api_username:"", api_password:"", opensearch_username:"", opensearch_password:"" });
    setEditManager(m);
  }

  async function deleteWazuh(id: string) {
    if (!confirm("Remove this Wazuh manager? Organizations using it will lose the connection.")) return;
    try { await api.delete(`/admin/wazuh-managers/${id}`); load(); }
    catch(e) { alert((e as Error).message); }
  }

  async function toggleActive(org: Org) {
    try { await api.patch(`/admin/organizations/${org.id}`, { is_active: !org.is_active }); load(); }
    catch(e) { alert((e as Error).message); }
  }

  const wazuhModalOpen = showWazuhModal || !!editManager;
  const isEdit = !!editManager;

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Organizations</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Multi-tenant organization and Wazuh manager configuration</p>
        </div>
        <div style={{ display:"flex",gap:"8px" }}>
          <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
            <RefreshCw size={12}/> Refresh
          </button>
          <button onClick={()=>setShowModal(true)} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 14px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"11px",fontWeight:600,cursor:"pointer",fontFamily:"inherit" }}>
            <Plus size={13}/> New Organization
          </button>
        </div>
      </div>

      {/* Stats */}
      <div style={{ display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:"10px" }}>
        {[
          { label:"Total",    value:orgs.length,                        color:C.accent },
          { label:"Active",   value:orgs.filter(o=>o.is_active).length, color:C.healthy },
          { label:"Inactive", value:orgs.filter(o=>!o.is_active).length,color:C.txMuted },
        ].map(s=>(
          <div key={s.label} style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"14px 16px" }}>
            <div style={{ fontSize:"24px",fontWeight:800,color:s.color,fontFamily:"monospace" }}>{loading?"…":s.value}</div>
            <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"2px" }}>{s.label}</div>
          </div>
        ))}
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      {/* Organizations table */}
      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        <div style={{ padding:"12px 14px",borderBottom:`1px solid ${C.border}`,fontSize:"13px",fontWeight:700,color:C.txPrimary }}>
          Organizations <span style={{ color:C.txMuted,fontWeight:400 }}>({orgs.length})</span>
        </div>
        {loading ? (
          <div style={{ padding:"20px 14px",display:"flex",flexDirection:"column",gap:"8px" }}>{[1,2,3].map(i=><div key={i} style={{ height:"36px",borderRadius:"4px",background:"#182438",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}</div>
        ) : orgs.length===0 ? (
          <div style={{ padding:"36px",textAlign:"center",color:C.txMuted,fontSize:"12px" }}>No organizations yet.</div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead><tr><th style={{ width:"30px" }}></th><th>Name</th><th>Slug</th><th>Wazuh Manager</th><th>Created</th><th>Status</th><th>Actions</th></tr></thead>
              <tbody>
                {orgs.map(org=>(
                  <>
                    <tr key={org.id} style={{ cursor:"pointer" }} onClick={()=>setExpanded(expanded===org.id?null:org.id)}>
                      <td style={{ color:C.txMuted }}>{expanded===org.id?<ChevronDown size={12}/>:<span style={{ fontSize:"10px" }}>›</span>}</td>
                      <td>
                        <div style={{ display:"flex",alignItems:"center",gap:"8px" }}>
                          <div style={{ width:"26px",height:"26px",borderRadius:"6px",background:`${C.accent}1a`,border:`1px solid ${C.accent}30`,display:"flex",alignItems:"center",justifyContent:"center",fontSize:"11px",fontWeight:800,color:C.accent,flexShrink:0 }}>{org.name.charAt(0)}</div>
                          <span style={{ color:C.txPrimary,fontWeight:600,fontSize:"12px" }}>{org.name}</span>
                        </div>
                      </td>
                      <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.txMuted }}>{org.slug}</span></td>
                      <td><span style={{ fontSize:"11px",color:org.wazuh_manager_id?C.healthy:C.txMuted }}>{org.wazuh_manager_id?(managers.find(m=>m.id===org.wazuh_manager_id)?.name??"assigned"):"Not assigned"}</span></td>
                      <td><span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted }}>{new Date(org.created_at).toLocaleDateString()}</span></td>
                      <td>
                        <span style={{ display:"inline-flex",alignItems:"center",gap:"4px",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",fontWeight:600,background:org.is_active?`${C.healthy}1a`:`${C.txMuted}1a`,color:org.is_active?C.healthy:C.txMuted,border:`1px solid ${org.is_active?C.healthy:C.txMuted}30` }}>
                          <span style={{ width:"5px",height:"5px",borderRadius:"50%",background:org.is_active?C.healthy:C.txMuted }}/>{org.is_active?"Active":"Inactive"}
                        </span>
                      </td>
                      <td>
                        <button onClick={e=>{e.stopPropagation();toggleActive(org);}}
                          style={{ padding:"3px 10px",borderRadius:"4px",border:`1px solid ${org.is_active?C.critical:C.healthy}40`,background:"transparent",color:org.is_active?C.critical:C.healthy,fontSize:"10px",cursor:"pointer",fontFamily:"inherit" }}>
                          {org.is_active?"Suspend":"Activate"}
                        </button>
                      </td>
                    </tr>
                    {expanded===org.id && (
                      <tr key={`${org.id}-exp`}><td/><td colSpan={6} style={{ background:"#182438",padding:"10px 14px",borderBottom:"1px solid #1A2535" }}>
                        <div style={{ display:"flex",gap:"20px",fontSize:"11px" }}>
                          <span style={{ color:C.txMuted }}>ID: <span style={{ color:C.accent,fontFamily:"monospace" }}>{org.id}</span></span>
                          <span style={{ color:C.txMuted }}>Manager ID: <span style={{ color:C.txPrimary,fontFamily:"monospace" }}>{org.wazuh_manager_id??"none"}</span></span>
                        </div>
                      </td></tr>
                    )}
                  </>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Wazuh Managers section */}
      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        <div style={{ padding:"12px 14px",borderBottom:`1px solid ${C.border}`,display:"flex",alignItems:"center",justifyContent:"space-between" }}>
          <span style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>Wazuh Managers <span style={{ color:C.txMuted,fontWeight:400 }}>({managers.length})</span></span>
          <button onClick={()=>{setWErr("");setWForm(EMPTY_WFORM);setShowWazuhModal(true);}} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"5px 10px",background:C.accent,border:"none",borderRadius:"5px",color:"#fff",fontSize:"11px",fontWeight:600,cursor:"pointer",fontFamily:"inherit" }}>
            <Plus size={12}/> Add Manager
          </button>
        </div>
        {managers.length===0 ? (
          <div style={{ padding:"24px",textAlign:"center",color:C.txMuted,fontSize:"12px" }}>No Wazuh managers registered.</div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead><tr><th>Name</th><th>Internal Host</th><th>Agent Host (External)</th><th>Indexer Host</th><th>API Port</th><th>Created</th><th></th></tr></thead>
              <tbody>
                {managers.map(m=>(
                  <tr key={m.id}>
                    <td><span style={{ color:C.txPrimary,fontWeight:600 }}>{m.name}</span></td>
                    <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.txMuted }}>{m.internal_ip}</span></td>
                    <td>
                      {m.external_ip ? (
                        <span style={{ fontFamily:"monospace",fontSize:"11px",color:C.healthy }}>{m.external_ip}</span>
                      ) : (
                        <span style={{ fontSize:"10px",color:C.medium }}>Not set — agents use internal</span>
                      )}
                    </td>
                    <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.txMuted }}>{m.opensearch_ip}</span></td>
                    <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.txMuted }}>{m.api_port}</span></td>
                    <td><span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted }}>{new Date(m.created_at).toLocaleDateString()}</span></td>
                    <td>
                      <div style={{ display:"flex",gap:"6px" }}>
                        <button onClick={()=>openEdit(m)} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"3px 8px",borderRadius:"4px",border:`1px solid ${C.border}`,background:"transparent",color:C.txMuted,fontSize:"10px",cursor:"pointer",fontFamily:"inherit" }}>
                          <Pencil size={10}/> Edit
                        </button>
                        <button onClick={()=>deleteWazuh(m.id)} style={{ padding:"3px 8px",borderRadius:"4px",border:`1px solid ${C.critical}40`,background:"transparent",color:C.critical,fontSize:"10px",cursor:"pointer",fontFamily:"inherit" }}>Remove</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* New Organization Modal */}
      {showModal && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"400px",maxWidth:"95vw" }}>
            <div style={{ padding:"16px 18px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>New Organization</div>
              <button onClick={()=>setShowModal(false)} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
            </div>
            <form onSubmit={createOrg} style={{ padding:"18px",display:"flex",flexDirection:"column",gap:"12px" }}>
              {formErr && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"5px",padding:"8px 10px",fontSize:"11px",color:C.critical }}>{formErr}</div>}
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Organization Name *</label>
                <input required value={form.name} onChange={e=>setForm(f=>({...f,name:e.target.value}))} placeholder="Acme Corporation" style={inp()}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Slug * <span style={{ fontWeight:400 }}>(lowercase, no spaces)</span></label>
                <input required value={form.slug} onChange={e=>setForm(f=>({...f,slug:e.target.value.toLowerCase().replace(/\s+/g,"-")}))} placeholder="acme" style={inp({fontFamily:"monospace"})}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Wazuh Manager</label>
                <select value={form.wazuh_manager_id} onChange={e=>setForm(f=>({...f,wazuh_manager_id:e.target.value}))} style={inp()}>
                  <option value="">None</option>
                  {managers.map(m=><option key={m.id} value={m.id}>{m.name} ({m.external_ip??m.internal_ip})</option>)}
                </select>
              </div>
              <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end" }}>
                <button type="button" onClick={()=>setShowModal(false)} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
                <button type="submit" disabled={saving} style={{ padding:"8px 16px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit",opacity:saving?0.7:1 }}>{saving?"Creating…":"Create"}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add / Edit Wazuh Manager Modal */}
      {wazuhModalOpen && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"460px",maxWidth:"95vw",maxHeight:"90vh",overflowY:"auto" }}>
            <div style={{ padding:"16px 18px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center",position:"sticky",top:0,background:C.card,zIndex:1 }}>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>{isEdit?"Edit Wazuh Manager":"Add Wazuh Manager"}</div>
              <button onClick={()=>{setShowWazuhModal(false);setEditManager(null);setWForm(EMPTY_WFORM);}} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
            </div>
            <form onSubmit={isEdit?saveEditManager:createWazuh} style={{ padding:"18px",display:"flex",flexDirection:"column",gap:"12px" }}>
              {wErr && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"5px",padding:"8px 10px",fontSize:"11px",color:C.critical }}>{wErr}</div>}

              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Display Name *</label>
                <input required value={wForm.name} onChange={e=>setWForm(f=>({...f,name:e.target.value}))} placeholder="Wazuh Production" style={inp()}/>
              </div>

              <div style={{ fontSize:"11px",fontWeight:700,color:C.txMuted,letterSpacing:"0.06em",paddingTop:"4px" }}>HOSTS</div>

              <div style={{ background:C.secondary,borderRadius:"6px",padding:"10px 12px",fontSize:"11px",color:C.txMuted,lineHeight:1.6 }}>
                <strong style={{ color:C.txPrimary }}>Internal Host</strong> — Docker hostname used by the Cyguru backend (inside Docker network).<br/>
                <strong style={{ color:C.txPrimary }}>Agent Host</strong> — IP or hostname used by <em>agents on other machines</em> to enroll. Use <code style={{ background:"#060C15",padding:"1px 4px",borderRadius:"3px",color:C.accent }}>localhost</code> if agents are on this same machine.
              </div>

              <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"10px" }}>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Internal Host *</label>
                  <input required value={wForm.internal_ip} onChange={e=>setWForm(f=>({...f,internal_ip:e.target.value}))} placeholder="wazuh-manager" style={inp({fontFamily:"monospace"})}/>
                </div>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Agent Host (External IP)</label>
                  <input value={wForm.external_ip} onChange={e=>setWForm(f=>({...f,external_ip:e.target.value}))} placeholder="localhost or 192.168.x.x" style={inp({fontFamily:"monospace"})}/>
                </div>
              </div>

              <div style={{ display:"grid",gridTemplateColumns:"1fr auto",gap:"10px" }}>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Indexer Host *</label>
                  <input required value={wForm.opensearch_ip} onChange={e=>setWForm(f=>({...f,opensearch_ip:e.target.value}))} placeholder="wazuh-indexer" style={inp({fontFamily:"monospace"})}/>
                </div>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>API Port</label>
                  <input required value={wForm.api_port} onChange={e=>setWForm(f=>({...f,api_port:e.target.value}))} style={inp({fontFamily:"monospace",width:"80px"})}/>
                </div>
              </div>

              <div style={{ fontSize:"11px",fontWeight:700,color:C.txMuted,letterSpacing:"0.06em",paddingTop:"4px",borderTop:`1px solid ${C.border}` }}>MANAGER API CREDENTIALS{isEdit&&<span style={{ fontWeight:400,fontSize:"10px" }}> — leave blank to keep existing</span>}</div>
              <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"10px" }}>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Username{isEdit?"":" *"}</label>
                  <input required={!isEdit} value={wForm.api_username} onChange={e=>setWForm(f=>({...f,api_username:e.target.value}))} placeholder={isEdit?"unchanged":"wazuh-wui"} style={inp({fontFamily:"monospace"})}/>
                </div>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Password{isEdit?"":" *"}</label>
                  <input required={!isEdit} type="password" value={wForm.api_password} onChange={e=>setWForm(f=>({...f,api_password:e.target.value}))} placeholder={isEdit?"unchanged":"••••••••"} style={inp()}/>
                </div>
              </div>

              <div style={{ fontSize:"11px",fontWeight:700,color:C.txMuted,letterSpacing:"0.06em",borderTop:`1px solid ${C.border}`,paddingTop:"4px" }}>INDEXER CREDENTIALS{isEdit&&<span style={{ fontWeight:400,fontSize:"10px" }}> — leave blank to keep existing</span>}</div>
              <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"10px" }}>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Username{isEdit?"":" *"}</label>
                  <input required={!isEdit} value={wForm.opensearch_username} onChange={e=>setWForm(f=>({...f,opensearch_username:e.target.value}))} placeholder={isEdit?"unchanged":"admin"} style={inp({fontFamily:"monospace"})}/>
                </div>
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Password{isEdit?"":" *"}</label>
                  <input required={!isEdit} type="password" value={wForm.opensearch_password} onChange={e=>setWForm(f=>({...f,opensearch_password:e.target.value}))} placeholder={isEdit?"unchanged":"••••••••"} style={inp()}/>
                </div>
              </div>

              <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end",marginTop:"4px" }}>
                <button type="button" onClick={()=>{setShowWazuhModal(false);setEditManager(null);setWForm(EMPTY_WFORM);}} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
                <button type="submit" disabled={saving} style={{ padding:"8px 16px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit",opacity:saving?0.7:1 }}>{saving?(isEdit?"Saving…":"Adding…"):(isEdit?"Save Changes":"Add Manager")}</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
