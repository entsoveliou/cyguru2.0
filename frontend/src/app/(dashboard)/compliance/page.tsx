"use client";

import { useEffect, useState, useCallback } from "react";
import { RefreshCw, ChevronRight, X, Shield, AlertTriangle, CheckCircle, XCircle, Info } from "lucide-react";
import { api } from "@/lib/api";

const C = {
  card:"#131D2D", secondary:"#182438", border:"#243247",
  critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6",
  healthy:"#22C55E", accent:"#3B82F6",
  txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B",
};

interface Agent { id:string; name:string; status?:string; }
interface Policy { policy_id:string; name:string; description:string; pass:number; fail:number; invalid:number; total_checks:number; score:number; end_scan:string; agent_id:string; }

interface CheckEnrichment { display_title:string; category:string; severity:string; why_it_matters:string; remediation:string; compliance_frameworks?:string; curated:boolean; }
interface SCACheck {
  check_id:number; title:string; description:string; rationale:string; remediation:string;
  result:string; compliance:Record<string,string[]>; policy_id:string; policy_name:string;
  enrichment:CheckEnrichment|null;
}
interface SCAFailedResponse { checks:SCACheck[]; agent_id:string; total:number; }

const SEV_COLOR: Record<string,string> = { critical:C.critical, high:C.high, medium:C.medium, low:C.low };

function scoreColor(score:number):string { return score>=80?C.healthy:score>=60?C.medium:C.critical; }

function SevBadge({ sev }: { sev:string }) {
  const col = SEV_COLOR[sev.toLowerCase()] ?? C.txMuted;
  const label = sev.charAt(0).toUpperCase()+sev.slice(1);
  return (
    <span style={{ display:"inline-flex",alignItems:"center",gap:"4px",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:`${col}1a`,color:col,border:`1px solid ${col}30` }}>
      {label}
    </span>
  );
}

export default function CompliancePage() {
  const [agents, setAgents]         = useState<Agent[]>([]);
  const [agentId, setAgentId]       = useState("000");
  const [policies, setPolicies]     = useState<Policy[]>([]);
  const [checks, setChecks]         = useState<SCACheck[]>([]);
  const [loading, setLoading]       = useState(false);
  const [checksLoading, setChecksLoading] = useState(false);
  const [error, setError]           = useState("");
  const [rev, setRev]               = useState(0);
  const [detail, setDetail]         = useState<SCACheck|null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>("All");

  useEffect(() => {
    api.get<{ agents:Agent[] }>("/wazuh/agents/live")
      .then(data => {
        const list = (data.agents ?? []).filter(a => a.id !== "000");
        setAgents(list);
        if (list.length > 0) setAgentId(list[0].id);
      }).catch(() => {});
  }, []);

  const loadPolicies = useCallback(async (aid:string) => {
    setLoading(true); setError("");
    try {
      const data = await api.get<{ policies:Policy[] }>(`/wazuh/sca?agent_id=${encodeURIComponent(aid)}`);
      setPolicies(data.policies ?? []);
    } catch (e:unknown) { setError(e instanceof Error ? e.message : "Failed"); }
    finally { setLoading(false); }
  }, []);

  const loadChecks = useCallback(async (aid:string) => {
    setChecksLoading(true);
    try {
      const data = await api.get<SCAFailedResponse>(`/wazuh/sca-failed?agent_id=${encodeURIComponent(aid)}`);
      setChecks(data.checks ?? []);
    } catch {}
    finally { setChecksLoading(false); }
  }, []);

  useEffect(() => { loadPolicies(agentId); loadChecks(agentId); setDetail(null); setCategoryFilter("All"); }, [agentId, rev, loadPolicies, loadChecks]);

  // Derive unique categories from enriched checks
  const categories = ["All", ...Array.from(new Set(checks.filter(c=>c.enrichment?.category).map(c=>c.enrichment!.category)))];
  const filteredChecks = checks.filter(c =>
    categoryFilter === "All" || c.enrichment?.category === categoryFilter
  );

  // Count by severity
  const sevCounts = checks.reduce((acc, c) => {
    const sev = c.enrichment?.severity ?? "unknown";
    acc[sev] = (acc[sev]||0)+1;
    return acc;
  }, {} as Record<string,number>);

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px" }}>
      {/* Header */}
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Configuration Assessment</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Security Configuration Assessment (SCA) — prioritised failed checks with remediation guidance</p>
        </div>
        <button onClick={() => setRev(r=>r+1)} style={{ display:"flex",alignItems:"center",gap:"6px",padding:"6px 12px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txPrimary,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      {/* Agent selector */}
      <div style={{ display:"flex",alignItems:"center",gap:"10px" }}>
        <label style={{ fontSize:"11px",color:C.txMuted,fontWeight:600 }}>Agent:</label>
        <select value={agentId} onChange={e=>{setAgentId(e.target.value);}}
          style={{ padding:"6px 10px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txPrimary,fontSize:"12px",outline:"none",fontFamily:"inherit" }}>
          <option value="000">000 — Manager</option>
          {agents.map(a=><option key={a.id} value={a.id}>{a.id} — {a.name}</option>)}
        </select>
      </div>

      {error && <div style={{ background:`${C.critical}18`,border:`1px solid ${C.critical}30`,borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical }}>{error}</div>}

      {/* Policy score cards */}
      {loading ? (
        <div style={{ display:"flex",flexDirection:"column",gap:"10px" }}>
          {[1,2].map(i=><div key={i} style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"16px",height:"80px" }}/>)}
        </div>
      ) : policies.length === 0 ? (
        <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"36px 24px",textAlign:"center",color:C.txMuted,fontSize:"12px",lineHeight:1.7 }}>
          No SCA policies found for this agent. Enable Security Configuration Assessment in Wazuh.
        </div>
      ) : (
        <div style={{ display:"flex",flexDirection:"column",gap:"10px" }}>
          {policies.map(pol => {
            const sc = scoreColor(pol.score);
            return (
              <div key={pol.policy_id} style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"14px 16px" }}>
                <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",marginBottom:"8px" }}>
                  <div>
                    <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>{pol.name}</div>
                    {pol.description && <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"2px",maxWidth:"600px" }}>{pol.description}</div>}
                  </div>
                  <span style={{ fontSize:"20px",fontWeight:800,color:sc,minWidth:"52px",textAlign:"right" }}>{pol.score}%</span>
                </div>
                <div style={{ height:"5px",background:C.secondary,borderRadius:"3px",overflow:"hidden",marginBottom:"10px" }}>
                  <div style={{ height:"100%",width:`${pol.score}%`,background:sc,borderRadius:"3px",transition:"width 0.4s" }}/>
                </div>
                <div style={{ display:"flex",gap:"16px",flexWrap:"wrap" }}>
                  {[{ label:"Passed",val:pol.pass,color:C.healthy,icon:<CheckCircle size={12}/> },{ label:"Failed",val:pol.fail,color:C.critical,icon:<XCircle size={12}/> },{ label:"Invalid",val:pol.invalid,color:C.txMuted,icon:<Info size={12}/> },{ label:"Total",val:pol.total_checks,color:C.txSecondary,icon:<Shield size={12}/> }]
                    .map(({ label,val,color,icon }) => (
                      <div key={label} style={{ display:"flex",alignItems:"center",gap:"5px" }}>
                        <span style={{ color,opacity:0.8 }}>{icon}</span>
                        <span style={{ fontSize:"13px",fontWeight:700,color }}>{val}</span>
                        <span style={{ fontSize:"10px",color:C.txMuted }}>{label}</span>
                      </div>
                    ))}
                  {pol.end_scan && <div style={{ marginLeft:"auto",fontSize:"10px",color:C.txMuted,alignSelf:"center" }}>Last scan: {new Date(pol.end_scan).toLocaleString()}</div>}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Failed checks section */}
      {checks.length > 0 && (
        <>
          <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center",flexWrap:"wrap",gap:"8px" }}>
            <div>
              <div style={{ fontSize:"14px",fontWeight:700,color:C.txPrimary }}>Failed Checks Requiring Attention</div>
              <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"2px" }}>
                {checks.length} failed checks —
                {sevCounts.critical ? ` ${sevCounts.critical} critical` : ""}
                {sevCounts.high ? ` ${sevCounts.high} high` : ""}
                {sevCounts.medium ? ` ${sevCounts.medium} medium` : ""}
              </div>
            </div>
            {/* Category filter */}
            <div style={{ display:"flex",gap:"5px",flexWrap:"wrap" }}>
              {categories.map(cat => (
                <button key={cat} onClick={()=>{setCategoryFilter(cat); setDetail(null);}}
                  style={{ padding:"4px 10px",borderRadius:"5px",border:`1px solid ${categoryFilter===cat?C.accent:C.border}`,background:categoryFilter===cat?`${C.accent}18`:"transparent",color:categoryFilter===cat?C.accent:C.txMuted,fontSize:"11px",fontWeight:categoryFilter===cat?700:400,cursor:"pointer",fontFamily:"inherit" }}>
                  {cat}
                </button>
              ))}
            </div>
          </div>

          <div style={{ display:"flex",gap:"10px",minHeight:0 }}>
            {/* Checks table */}
            <div style={{ flex:detail?2:1,background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",overflow:"hidden" }}>
              {checksLoading ? (
                <div style={{ padding:"20px",display:"flex",flexDirection:"column",gap:"8px" }}>
                  {[1,2,3,4].map(i=><div key={i} style={{ height:"36px",borderRadius:"4px",background:C.secondary }}/>)}
                </div>
              ) : (
                <div style={{ overflowX:"auto",maxHeight:"420px",overflowY:"auto" }}>
                  <table className="tbl">
                    <thead><tr><th>Check</th><th>Category</th><th>Priority</th><th>Policy</th><th></th></tr></thead>
                    <tbody>
                      {filteredChecks.map((chk,i) => {
                        const isSelected = detail?.check_id === chk.check_id && detail?.policy_id === chk.policy_id;
                        const sev = chk.enrichment?.severity;
                        return (
                          <tr key={`${chk.policy_id}-${chk.check_id}-${i}`} onClick={()=>setDetail(isSelected?null:chk)}
                            style={{ cursor:"pointer",background:isSelected?`${C.accent}10`:"transparent" }}>
                            <td style={{ maxWidth:"300px" }}>
                              <div style={{ fontSize:"11px",color:C.txPrimary,fontWeight:600,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" }}>
                                {chk.enrichment?.display_title || chk.title}
                              </div>
                            </td>
                            <td><span style={{ fontSize:"10px",color:C.txMuted }}>{chk.enrichment?.category||"General"}</span></td>
                            <td>{sev ? <SevBadge sev={sev}/> : <span style={{ fontSize:"10px",color:C.txMuted }}>—</span>}</td>
                            <td><span style={{ fontSize:"10px",color:C.txMuted,fontFamily:"monospace" }}>{chk.policy_name}</span></td>
                            <td><ChevronRight size={12} style={{ color:C.txMuted }}/></td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Detail panel */}
            {detail && (
              <div style={{ flex:3,background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",display:"flex",flexDirection:"column",maxHeight:"420px",overflow:"hidden" }}>
                <div style={{ padding:"14px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexShrink:0 }}>
                  <div>
                    <div style={{ display:"flex",alignItems:"center",gap:"8px",marginBottom:"4px",flexWrap:"wrap" }}>
                      {detail.enrichment?.category && <span style={{ fontSize:"10px",background:`${C.accent}1a`,color:C.accent,borderRadius:"4px",padding:"2px 7px",fontWeight:700 }}>{detail.enrichment.category}</span>}
                      {detail.enrichment?.severity && <SevBadge sev={detail.enrichment.severity}/>}
                    </div>
                    <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>
                      {detail.enrichment?.display_title || detail.title}
                    </div>
                  </div>
                  <button onClick={()=>setDetail(null)} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted,padding:"2px",flexShrink:0 }}><X size={14}/></button>
                </div>

                <div style={{ flex:1,overflowY:"auto",padding:"16px",display:"flex",flexDirection:"column",gap:"12px" }}>
                  {/* Why it matters */}
                  {detail.enrichment?.why_it_matters && (
                    <div>
                      <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,textTransform:"uppercase",letterSpacing:"0.06em",marginBottom:"6px" }}>Why It Matters</div>
                      <div style={{ fontSize:"12px",color:C.txSecondary,lineHeight:"1.65",padding:"10px 12px",background:`${C.critical}08`,border:`1px solid ${C.critical}20`,borderRadius:"6px" }}>
                        {detail.enrichment.why_it_matters}
                      </div>
                    </div>
                  )}

                  {/* Wazuh rationale fallback */}
                  {!detail.enrichment?.why_it_matters && detail.rationale && (
                    <div>
                      <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,textTransform:"uppercase",letterSpacing:"0.06em",marginBottom:"6px" }}>Rationale</div>
                      <div style={{ fontSize:"12px",color:C.txSecondary,lineHeight:"1.65" }}>{detail.rationale}</div>
                    </div>
                  )}

                  {/* Remediation */}
                  <div>
                    <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,textTransform:"uppercase",letterSpacing:"0.06em",marginBottom:"6px" }}>
                      {detail.enrichment?.curated ? "Remediation Steps" : "Remediation"}
                    </div>
                    <div style={{ background:`${C.healthy}08`,border:`1px solid ${C.healthy}25`,borderRadius:"6px",padding:"10px 12px" }}>
                      {(detail.enrichment?.remediation || detail.remediation || "No remediation guidance available.").split(/\n|\d+\.\s/).filter(Boolean).map((step,i) => (
                        <div key={i} style={{ display:"flex",gap:"8px",marginBottom:"5px",fontSize:"12px",color:C.txSecondary,lineHeight:"1.55" }}>
                          {i>0 && <span style={{ color:C.healthy,fontWeight:700,flexShrink:0,marginTop:"1px" }}>{i}.</span>}
                          <span>{step.trim()}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Compliance */}
                  {(detail.enrichment?.compliance_frameworks || Object.keys(detail.compliance||{}).length > 0) && (
                    <div>
                      <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,textTransform:"uppercase",letterSpacing:"0.06em",marginBottom:"6px" }}>Compliance Mapping</div>
                      <div style={{ display:"flex",gap:"6px",flexWrap:"wrap" }}>
                        {detail.enrichment?.compliance_frameworks && detail.enrichment.compliance_frameworks.split(",").map(cf => (
                          <span key={cf} style={{ padding:"2px 8px",background:`${C.medium}18`,border:`1px solid ${C.medium}30`,borderRadius:"4px",fontSize:"10px",color:C.medium,fontWeight:600 }}>{cf.trim()}</span>
                        ))}
                        {!detail.enrichment?.compliance_frameworks && Object.entries(detail.compliance||{}).map(([framework, refs]) =>
                          (refs as string[]).map(ref => (
                            <span key={`${framework}-${ref}`} style={{ padding:"2px 8px",background:`${C.medium}18`,border:`1px solid ${C.medium}30`,borderRadius:"4px",fontSize:"10px",color:C.medium,fontWeight:600 }}>
                              {framework.toUpperCase()} {ref}
                            </span>
                          ))
                        )}
                      </div>
                    </div>
                  )}

                  {/* Raw check info */}
                  <div style={{ borderTop:`1px solid ${C.border}`,paddingTop:"10px",display:"flex",gap:"16px",flexWrap:"wrap" }}>
                    <div><span style={{ fontSize:"10px",color:C.txMuted }}>Check ID</span><div style={{ fontFamily:"monospace",fontSize:"11px",color:C.txSecondary }}>{detail.check_id}</div></div>
                    <div><span style={{ fontSize:"10px",color:C.txMuted }}>Policy</span><div style={{ fontSize:"11px",color:C.txSecondary }}>{detail.policy_name}</div></div>
                    <div><span style={{ fontSize:"10px",color:C.txMuted }}>Result</span><div style={{ fontSize:"11px",color:C.critical,fontWeight:600 }}>{detail.result}</div></div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
