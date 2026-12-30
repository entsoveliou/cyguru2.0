"use client";
import { useEffect, useState, useCallback } from "react";
import { BookOpen, RefreshCw, Search, X, ChevronLeft, ChevronRight, ChevronDown, ChevronUp } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface Rule {
  id: number; level: number; description: string;
  groups?: string[]; filename?: string; status?: string;
  mitre?: { id?: string[]; tactic?: string[]; technique?: string[] };
  pci_dss?: string[]; gdpr?: string[]; hipaa?: string[];
  nist_800_53?: string[]; gpg13?: string[]; tsc?: string[];
}
interface RulesResp { rules: Rule[]; total: number; error?: string; }
interface GroupsResp { groups: string[]; error?: string; }

function levelColor(l: number) { return l>=13?C.critical:l>=10?C.high:l>=7?C.medium:C.low; }
function levelLabel(l: number) { return l>=13?"Critical":l>=10?"High":l>=7?"Medium":"Low"; }

type LevelFilter = ""|"13"|"10"|"7"|"1";
const LEVEL_MIN: Record<string,number|undefined> = { "":undefined,"13":13,"10":10,"7":7,"1":1 };
const LEVEL_LABELS: Record<string,string> = { "":"All","13":"Critical","10":"High","7":"Medium","1":"Low" };

const PAGE_SIZE = 500;

export default function RulesPage() {
  const [data, setData]         = useState<RulesResp>({ rules:[], total:0 });
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [groups, setGroups]     = useState<string[]>([]);
  const [page, setPage]         = useState(0);
  const [expanded, setExpanded] = useState<number|null>(null);

  const [search, setSearch] = useState("");
  const [q, setQ]           = useState("");
  const [levelF, setLevelF] = useState<LevelFilter>("");
  const [groupF, setGroupF] = useState("");
  const [statusF, setStatusF] = useState("");

  useEffect(() => {
    api.get<GroupsResp>("/wazuh/rules/groups").then(d => setGroups(d.groups ?? [])).catch(()=>{});
  }, []);

  const load = useCallback(() => {
    setLoading(true); setError("");
    const p = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(page * PAGE_SIZE) });
    if (q)       p.set("search", q);
    if (levelF)  p.set("level", String(LEVEL_MIN[levelF]));
    if (groupF)  p.set("group", groupF);
    if (statusF) p.set("status", statusF);
    api.get<RulesResp>(`/wazuh/rules?${p}`)
      .then(d => { setData(d); setLoading(false); if(d.error) setError(d.error); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [q, levelF, groupF, statusF, page]);

  useEffect(() => { load(); }, [load]);

  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));

  const compliance = (rule: Rule) => {
    const tags: {label:string;color:string}[] = [];
    if (rule.pci_dss?.length)     tags.push({ label:"PCI",   color:"#8B5CF6" });
    if (rule.gdpr?.length)        tags.push({ label:"GDPR",  color:"#EC4899" });
    if (rule.hipaa?.length)       tags.push({ label:"HIPAA", color:"#06B6D4" });
    if (rule.nist_800_53?.length) tags.push({ label:"NIST",  color:"#10B981" });
    if (rule.tsc?.length)         tags.push({ label:"TSC",   color:"#F59E0B" });
    return tags;
  };

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"12px" }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexWrap:"wrap",gap:"10px" }}>
        <div style={{ display:"flex",alignItems:"center",gap:"10px" }}>
          <div style={{ width:"38px",height:"38px",borderRadius:"10px",background:`${C.accent}18`,border:`1px solid ${C.accent}30`,display:"flex",alignItems:"center",justifyContent:"center" }}>
            <BookOpen size={20} style={{ color:C.accent }}/>
          </div>
          <div>
            <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Alert Rules</h1>
            <p style={{ fontSize:"12px",color:C.txMuted,margin:0 }}>Wazuh rule catalog — {data.total.toLocaleString()} rules</p>
          </div>
        </div>
        <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"12px 14px",display:"flex",gap:"10px",flexWrap:"wrap",alignItems:"center" }}>
        <div style={{ display:"flex",alignItems:"center",gap:"6px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"5px",padding:"6px 10px",flex:1,minWidth:"200px" }}>
          <Search size={12} style={{ color:C.txMuted }}/>
          <input value={search} onChange={e=>setSearch(e.target.value)}
            onKeyDown={e=>{ if(e.key==="Enter"){setQ(search);setPage(0);} }}
            placeholder="Search description, ID, group… (Enter)"
            style={{ background:"transparent",border:"none",outline:"none",fontSize:"12px",color:C.txPrimary,fontFamily:"inherit",width:"100%" }}/>
          {q && <button onClick={()=>{setSearch("");setQ("");}} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted,display:"flex",padding:0 }}><X size={11}/></button>}
        </div>

        <div style={{ display:"flex",gap:"4px" }}>
          {(["","13","10","7","1"] as LevelFilter[]).map(l => {
            const col = l===""?C.accent:levelColor(Number(l));
            return (
              <button key={l} onClick={()=>{setLevelF(l);setPage(0);}}
                style={{ padding:"4px 10px",borderRadius:"4px",border:`1px solid ${levelF===l?col:C.border}`,background:levelF===l?`${col}1a`:"transparent",color:levelF===l?col:C.txMuted,fontSize:"11px",fontWeight:levelF===l?700:400,cursor:"pointer",fontFamily:"inherit" }}>
                {LEVEL_LABELS[l]}
              </button>
            );
          })}
        </div>

        <select value={groupF} onChange={e=>{setGroupF(e.target.value);setPage(0);}}
          style={{ background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"5px",padding:"6px 10px",fontSize:"12px",color:groupF?C.txPrimary:C.txMuted,fontFamily:"inherit",cursor:"pointer",minWidth:"150px" }}>
          <option value="">All Groups</option>
          {groups.map(g=><option key={g} value={g}>{g}</option>)}
        </select>

        <div style={{ display:"flex",gap:"4px" }}>
          {[["","All"],["enabled","Enabled"],["disabled","Disabled"]].map(([v,l])=>(
            <button key={v} onClick={()=>{setStatusF(v);setPage(0);}}
              style={{ padding:"4px 10px",borderRadius:"4px",border:`1px solid ${statusF===v?C.accent:C.border}`,background:statusF===v?`${C.accent}1a`:"transparent",color:statusF===v?C.accent:C.txMuted,fontSize:"11px",fontWeight:statusF===v?700:400,cursor:"pointer",fontFamily:"inherit" }}>
              {l}
            </button>
          ))}
        </div>
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",overflow:"hidden" }}>
        {loading ? (
          <div style={{ padding:"16px",display:"flex",flexDirection:"column",gap:"8px" }}>
            {[1,2,3,4,5,6].map(i=><div key={i} style={{ height:"38px",borderRadius:"4px",background:C.secondary,animation:"pulse-dot 1.5s ease-in-out infinite" }}/>)}
          </div>
        ) : data.rules.length === 0 ? (
          <div style={{ padding:"64px 24px",textAlign:"center" }}>
            <BookOpen size={32} style={{ color:`${C.accent}60`,display:"block",margin:"0 auto 12px" }}/>
            <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>No Rules Found</div>
            <div style={{ fontSize:"12px",color:C.txMuted }}>Try different search terms or filters.</div>
          </div>
        ) : (
          <div style={{ overflowX:"auto" }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ width:"20px" }}></th>
                  <th>ID</th>
                  <th>Level</th>
                  <th>Description</th>
                  <th>Groups</th>
                  <th>File</th>
                  <th>MITRE</th>
                  <th>Compliance</th>
                </tr>
              </thead>
              <tbody>
                {data.rules.map(rule => {
                  const col = levelColor(rule.level);
                  const isOpen = expanded === rule.id;
                  const tags = compliance(rule);
                  const tactics = rule.mitre?.tactic ?? [];
                  const techIds = rule.mitre?.id ?? [];
                  return (
                    <>
                      <tr key={rule.id} onClick={()=>setExpanded(isOpen?null:rule.id)} style={{ cursor:"pointer" }}>
                        <td style={{ color:C.txMuted }}>{isOpen?<ChevronUp size={11}/>:<ChevronDown size={11}/>}</td>
                        <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.accent,fontWeight:700 }}>{rule.id}</span></td>
                        <td><span style={{ display:"inline-flex",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:`${col}1a`,color:col,border:`1px solid ${col}30`,whiteSpace:"nowrap" }}>{rule.level} · {levelLabel(rule.level)}</span></td>
                        <td style={{ maxWidth:"320px" }}><span style={{ fontSize:"11px",color:C.txSecondary }}>{rule.description}</span></td>
                        <td>
                          <div style={{ display:"flex",gap:"3px",flexWrap:"wrap",maxWidth:"180px" }}>
                            {(rule.groups??[]).slice(0,3).map(g=><span key={g} style={{ fontSize:"9px",padding:"1px 5px",borderRadius:"3px",background:`${C.accent}18`,color:C.accent,fontFamily:"monospace" }}>{g}</span>)}
                            {(rule.groups??[]).length>3 && <span style={{ fontSize:"9px",color:C.txMuted }}>+{(rule.groups??[]).length-3}</span>}
                          </div>
                        </td>
                        <td><span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted }}>{rule.filename ?? "—"}</span></td>
                        <td>
                          {tactics.length>0 && <div style={{ fontSize:"10px",color:C.medium,fontWeight:600 }}>{tactics[0]}</div>}
                          {techIds[0] && <div style={{ fontSize:"9px",color:C.txMuted,fontFamily:"monospace" }}>{techIds[0]}</div>}
                        </td>
                        <td>
                          <div style={{ display:"flex",gap:"3px",flexWrap:"wrap" }}>
                            {tags.map(t=><span key={t.label} style={{ fontSize:"9px",padding:"1px 5px",borderRadius:"3px",background:`${t.color}18`,color:t.color,fontWeight:600 }}>{t.label}</span>)}
                          </div>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr key={`${rule.id}-exp`}>
                          <td/>
                          <td colSpan={7} style={{ background:"#0A1220",padding:"12px 14px",borderBottom:`1px solid ${C.border}` }}>
                            <div style={{ display:"flex",flexDirection:"column",gap:"8px" }}>
                              <div style={{ display:"flex",gap:"20px",flexWrap:"wrap" }}>
                                <span style={{ fontSize:"11px",color:C.txMuted }}>Status: <span style={{ color:rule.status==="disabled"?C.critical:C.healthy }}>{rule.status ?? "enabled"}</span></span>
                                {rule.filename && <span style={{ fontSize:"11px",color:C.txMuted }}>File: <span style={{ color:C.txSecondary,fontFamily:"monospace" }}>{rule.filename}</span></span>}
                              </div>
                              {(rule.groups??[]).length>0 && (
                                <div style={{ fontSize:"11px",color:C.txMuted }}>All groups: {(rule.groups??[]).map(g=><span key={g} style={{ marginRight:"5px",fontFamily:"monospace",color:C.accent,fontSize:"10px" }}>{g}</span>)}</div>
                              )}
                              {tactics.length>0 && (
                                <div style={{ fontSize:"11px",color:C.txMuted }}>MITRE Tactics: <span style={{ color:C.medium }}>{tactics.join(", ")}</span> · IDs: <span style={{ color:C.txSecondary,fontFamily:"monospace" }}>{techIds.join(", ")}</span></div>
                              )}
                              {tags.length>0 && (
                                <div style={{ display:"flex",gap:"10px",flexWrap:"wrap" }}>
                                  {rule.pci_dss?.length ? <span style={{ fontSize:"10px",color:"#8B5CF6" }}>PCI DSS: {rule.pci_dss.join(", ")}</span> : null}
                                  {rule.gdpr?.length ? <span style={{ fontSize:"10px",color:"#EC4899" }}>GDPR: {rule.gdpr.join(", ")}</span> : null}
                                  {rule.hipaa?.length ? <span style={{ fontSize:"10px",color:"#06B6D4" }}>HIPAA: {rule.hipaa.join(", ")}</span> : null}
                                  {rule.nist_800_53?.length ? <span style={{ fontSize:"10px",color:"#10B981" }}>NIST 800-53: {rule.nist_800_53.join(", ")}</span> : null}
                                </div>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {!loading && data.total > PAGE_SIZE && (
        <div style={{ display:"flex",alignItems:"center",justifyContent:"space-between",padding:"2px" }}>
          <span style={{ fontSize:"11px",color:C.txMuted }}>Page {page+1} of {totalPages} — {data.total.toLocaleString()} rules</span>
          <div style={{ display:"flex",gap:"6px" }}>
            <button onClick={()=>setPage(p=>Math.max(0,p-1))} disabled={page===0} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:page===0?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page===0?"default":"pointer",fontFamily:"inherit" }}><ChevronLeft size={12}/> Prev</button>
            <button onClick={()=>setPage(p=>Math.min(totalPages-1,p+1))} disabled={page>=totalPages-1} style={{ display:"flex",alignItems:"center",gap:"4px",padding:"5px 10px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"5px",color:page>=totalPages-1?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page>=totalPages-1?"default":"pointer",fontFamily:"inherit" }}>Next <ChevronRight size={12}/></button>
          </div>
        </div>
      )}
    </div>
  );
}
