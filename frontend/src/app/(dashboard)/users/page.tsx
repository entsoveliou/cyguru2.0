"use client";

import { useEffect, useState } from "react";
import { UserCheck, UserX, Shield, Users, Plus, X, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { useAuthStore } from "@/store/auth";

const C = { bg:"#090E18",card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface ApiUser { id:string; email:string; full_name:string; role:string; is_active:boolean; mfa_enabled:boolean; organization_id:string|null; created_at:string; }
interface Org { id:string; name:string; slug:string; }

const ROLE_COLOR: Record<string,string> = { SUPER_ADMIN:"#A855F7",ORG_ADMIN:C.critical,ORG_ANALYST:C.accent,ORG_VIEWER:C.txMuted };
const ROLE_LABEL: Record<string,string> = { SUPER_ADMIN:"Super Admin",ORG_ADMIN:"Admin",ORG_ANALYST:"Analyst",ORG_VIEWER:"Viewer" };

function inp(extra?: React.CSSProperties): React.CSSProperties {
  return { background:"#182438",border:"1px solid #243247",borderRadius:"5px",padding:"8px 10px",fontSize:"12px",color:"#E5E7EB",outline:"none",fontFamily:"inherit",width:"100%",boxSizing:"border-box",...extra };
}

export default function UsersPage() {
  const { user: me } = useAuthStore();
  const isSuperAdmin = me?.role === "SUPER_ADMIN";

  const [users, setUsers]         = useState<ApiUser[]>([]);
  const [orgs, setOrgs]           = useState<Org[]>([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [showModal, setShowModal] = useState(false);
  const [saving, setSaving]       = useState(false);
  const [formErr, setFormErr]     = useState("");
  const [confirmDel, setConfirmDel] = useState<string|null>(null);

  const [form, setForm] = useState({ email:"", full_name:"", password:"", role:"ORG_VIEWER", organization_id:"" });

  function load() {
    setLoading(true);
    const userUrl = isSuperAdmin ? "/admin/users" : "/organization/users";
    const calls: Promise<unknown>[] = [api.get<ApiUser[]>(userUrl)];
    if (isSuperAdmin) calls.push(api.get<Org[]>("/admin/organizations"));
    Promise.all(calls)
      .then(([u, o]) => { setUsers(u as ApiUser[]); if (o) setOrgs(o as Org[]); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }

  useEffect(() => { if (me) load(); }, [me]);

  async function create(e: React.FormEvent) {
    e.preventDefault(); setFormErr(""); setSaving(true);
    try {
      const url = isSuperAdmin ? "/admin/users" : "/organization/users";
      const body: Record<string,string> = { email:form.email, full_name:form.full_name, password:form.password, role:form.role };
      if (isSuperAdmin && form.organization_id) body.organization_id = form.organization_id;
      await api.post(url, body);
      setShowModal(false); setForm({ email:"", full_name:"", password:"", role:"ORG_VIEWER", organization_id:"" }); load();
    } catch(err: unknown) { setFormErr((err as Error).message); }
    setSaving(false);
  }

  async function toggleActive(u: ApiUser) {
    try {
      const url = isSuperAdmin ? `/admin/users/${u.id}` : `/organization/users/${u.id}`;
      await api.patch(url, { is_active: !u.is_active }); load();
    } catch(e) { alert((e as Error).message); }
  }

  async function deleteUser(id: string) {
    try {
      const url = isSuperAdmin ? `/admin/users/${id}` : `/organization/users/${id}`;
      await api.delete(url); setConfirmDel(null); load();
    } catch(e) { alert((e as Error).message); }
  }

  const counts = { active:users.filter(u=>u.is_active).length, inactive:users.filter(u=>!u.is_active).length, mfa:users.filter(u=>u.mfa_enabled).length };

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>User Management</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Access control, roles, and authentication status</p>
        </div>
        <button onClick={()=>setShowModal(true)} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 14px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"11px",fontWeight:600,cursor:"pointer",fontFamily:"inherit" }}>
          <Plus size={13}/> Invite User
        </button>
      </div>

      <div style={{ display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"10px" }}>
        {[
          { label:"Total Users",   value:users.length,      icon:<Users size={16} style={{ color:C.accent }}/>,      bg:`${C.accent}18` },
          { label:"Active",        value:counts.active,     icon:<UserCheck size={16} style={{ color:C.healthy }}/>,  bg:`${C.healthy}18` },
          { label:"Inactive",      value:counts.inactive,   icon:<UserX size={16} style={{ color:C.txMuted }}/>,      bg:"#64748B18" },
          { label:"MFA Enabled",   value:counts.mfa,        icon:<Shield size={16} style={{ color:C.medium }}/>,      bg:`${C.medium}18` },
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
          Users <span style={{ color:C.txMuted,fontWeight:400 }}>({users.length})</span>
        </div>
        {loading ? (
          <div style={{ padding:"20px 14px",display:"flex",flexDirection:"column",gap:"8px" }}>
            {[1,2,3].map(i=><div key={i} style={{ height:"36px",borderRadius:"4px",background:"#182438",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}
          </div>
        ) : users.length===0 ? (
          <div style={{ padding:"36px",textAlign:"center",color:C.txMuted,fontSize:"12px" }}>No users found.</div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead><tr><th>User</th><th>Role</th><th>MFA</th><th>Created</th><th>Status</th><th>Actions</th></tr></thead>
              <tbody>
                {users.map(u=>{
                  const rc=ROLE_COLOR[u.role]??C.txMuted;
                  return (
                    <tr key={u.id}>
                      <td>
                        <div style={{ display:"flex",alignItems:"center",gap:"9px" }}>
                          <div style={{ width:"30px",height:"30px",borderRadius:"50%",background:`${C.accent}25`,display:"flex",alignItems:"center",justifyContent:"center",fontSize:"12px",fontWeight:700,color:C.accent,flexShrink:0 }}>
                            {u.full_name.split(" ").map(n=>n[0]).join("").slice(0,2)}
                          </div>
                          <div>
                            <div style={{ color:C.txPrimary,fontWeight:600,fontSize:"12px" }}>{u.full_name}</div>
                            <div style={{ color:C.txMuted,fontSize:"10px" }}>{u.email}</div>
                          </div>
                        </div>
                      </td>
                      <td><span style={{ display:"inline-block",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:`${rc}1a`,color:rc,border:`1px solid ${rc}30` }}>{ROLE_LABEL[u.role]??u.role}</span></td>
                      <td>{u.mfa_enabled?<span style={{ color:C.healthy,fontSize:"10px",fontWeight:700 }}>✓ On</span>:<span style={{ color:C.txMuted,fontSize:"10px" }}>Off</span>}</td>
                      <td><span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted }}>{new Date(u.created_at).toLocaleDateString()}</span></td>
                      <td>
                        <span style={{ display:"inline-flex",alignItems:"center",gap:"4px",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",fontWeight:600,background:u.is_active?`${C.healthy}1a`:`${C.txMuted}1a`,color:u.is_active?C.healthy:C.txMuted,border:`1px solid ${u.is_active?C.healthy:C.txMuted}30` }}>
                          <span style={{ width:"5px",height:"5px",borderRadius:"50%",background:u.is_active?C.healthy:C.txMuted }}/>{u.is_active?"Active":"Inactive"}
                        </span>
                      </td>
                      <td>
                        <div style={{ display:"flex",gap:"4px" }}>
                          {u.id!==me?.id && (
                            <>
                              <button onClick={()=>toggleActive(u)} style={{ padding:"3px 8px",borderRadius:"4px",border:`1px solid ${C.border}`,background:"transparent",color:C.txMuted,fontSize:"10px",cursor:"pointer",fontFamily:"inherit" }}>
                                {u.is_active?"Deactivate":"Activate"}
                              </button>
                              <button onClick={()=>setConfirmDel(u.id)} style={{ padding:"3px 8px",borderRadius:"4px",border:`1px solid ${C.critical}40`,background:"transparent",color:C.critical,fontSize:"10px",cursor:"pointer",fontFamily:"inherit" }}>
                                <Trash2 size={10}/>
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Invite Modal */}
      {showModal && (
        <div style={{ position:"fixed",inset:0,background:"rgba(0,0,0,0.6)",display:"flex",alignItems:"center",justifyContent:"center",zIndex:50 }}>
          <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"10px",width:"400px",maxWidth:"95vw" }}>
            <div style={{ padding:"16px 18px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center" }}>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>Invite User</div>
              <button onClick={()=>setShowModal(false)} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted }}><X size={14}/></button>
            </div>
            <form onSubmit={create} style={{ padding:"18px",display:"flex",flexDirection:"column",gap:"12px" }}>
              {formErr && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"5px",padding:"8px 10px",fontSize:"11px",color:C.critical }}>{formErr}</div>}
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Full Name *</label>
                <input required value={form.full_name} onChange={e=>setForm(f=>({...f,full_name:e.target.value}))} placeholder="Jane Smith" style={inp()}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Email *</label>
                <input required type="email" value={form.email} onChange={e=>setForm(f=>({...f,email:e.target.value}))} placeholder="jane@company.com" style={inp()}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Password *</label>
                <input required type="password" value={form.password} onChange={e=>setForm(f=>({...f,password:e.target.value}))} placeholder="••••••••" style={inp()}/>
              </div>
              <div>
                <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Role</label>
                <select value={form.role} onChange={e=>setForm(f=>({...f,role:e.target.value}))} style={inp()}>
                  <option value="ORG_VIEWER">Viewer</option>
                  <option value="ORG_ANALYST">Analyst</option>
                  <option value="ORG_ADMIN">Admin</option>
                  {isSuperAdmin && <option value="SUPER_ADMIN">Super Admin</option>}
                </select>
              </div>
              {isSuperAdmin && (
                <div>
                  <label style={{ display:"block",fontSize:"11px",color:C.txMuted,fontWeight:600,marginBottom:"5px" }}>Organization</label>
                  <select value={form.organization_id} onChange={e=>setForm(f=>({...f,organization_id:e.target.value}))} style={inp()}>
                    <option value="">None</option>
                    {orgs.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}
                  </select>
                </div>
              )}
              <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end",marginTop:"4px" }}>
                <button type="button" onClick={()=>setShowModal(false)} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
                <button type="submit" disabled={saving} style={{ padding:"8px 16px",background:C.accent,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit",opacity:saving?0.7:1 }}>
                  {saving?"Creating…":"Create User"}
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
            <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary,marginBottom:"8px" }}>Delete User?</div>
            <div style={{ fontSize:"12px",color:C.txMuted,marginBottom:"16px" }}>This action cannot be undone.</div>
            <div style={{ display:"flex",gap:"8px",justifyContent:"flex-end" }}>
              <button onClick={()=>setConfirmDel(null)} style={{ padding:"8px 16px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txSecondary,fontSize:"12px",cursor:"pointer",fontFamily:"inherit" }}>Cancel</button>
              <button onClick={()=>deleteUser(confirmDel)} style={{ padding:"8px 16px",background:C.critical,border:"none",borderRadius:"6px",color:"#fff",fontSize:"12px",fontWeight:600,cursor:"pointer",fontFamily:"inherit" }}>Delete</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
