"use client";

import { useEffect, useState, useCallback } from "react";
import { Bug, RefreshCw, ChevronRight, X, Shield, AlertTriangle, Info, ExternalLink } from "lucide-react";
import { api } from "@/lib/api";

const C = { bg:"#090E18",card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",info:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface AgentSummary { agent_id:string; agent_name:string; critical:number; high:number; medium:number; low:number; total:number; }
interface VulnEnrichment { title?:string; why_it_matters?:string; remediation?:string; tags?:string; curated:boolean; }
interface VulnHit {
  _id:string;
  enrichment: VulnEnrichment;
  agent:{ id:string; name:string; ip?:string };
  vulnerability:{
    id:string; severity:string; description?:string;
    published_at?:string; detected_at?:string;
    score?:{ base?:number; version?:string };
    package?:{ name?:string; version?:string; architecture?:string };
    reference?:string;
  };
}
interface VulnsResponse { hits:VulnHit[]; total:number; }

const SEV_COLOR: Record<string,string> = { Critical:C.critical, High:C.high, Medium:C.medium, Low:C.low };
const SEV_ICON: Record<string,React.ReactNode> = {
  Critical: <AlertTriangle size={12}/>,
  High: <AlertTriangle size={12}/>,
  Medium: <Shield size={12}/>,
  Low: <Info size={12}/>,
};

function SevBadge({ sev }: { sev:string }) {
  const col = SEV_COLOR[sev] ?? C.txMuted;
  return (
    <span style={{ display:"inline-flex",alignItems:"center",gap:"4px",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:`${col}1a`,color:col,border:`1px solid ${col}30` }}>
      {SEV_ICON[sev]}{sev}
    </span>
  );
}

function CountPill({ n, col }: { n:number; col:string }) {
  if (!n) return null;
  return <span style={{ display:"inline-block",minWidth:"22px",padding:"1px 5px",borderRadius:"4px",fontSize:"10px",fontWeight:700,background:`${col}20`,color:col,textAlign:"center" }}>{n}</span>;
}

export default function VulnerabilitiesPage() {
  const [agents, setAgents]         = useState<AgentSummary[]>([]);
  const [agentsLoading, setAgentsLoading] = useState(true);
  const [selectedAgent, setSelectedAgent] = useState<AgentSummary|null>(null);
  const [vulns, setVulns]           = useState<VulnsResponse>({ hits:[], total:0 });
  const [vulnsLoading, setVulnsLoading] = useState(false);
  const [sevFilter, setSevFilter]   = useState<string>("Critical,High");
  const [page, setPage]             = useState(0);
  const [detail, setDetail]         = useState<VulnHit|null>(null);
  const [error, setError]           = useState("");

  const loadAgents = useCallback(() => {
    setAgentsLoading(true);
    api.get<AgentSummary[]>("/wazuh/vuln-agents")
      .then(d => { setAgents(d); setAgentsLoading(false); if (d.length && !selectedAgent) setSelectedAgent(d[0]); })
      .catch(e => { setError(e.message); setAgentsLoading(false); });
  }, []);

  useEffect(() => { loadAgents(); }, [loadAgents]);

  const loadVulns = useCallback((agent: AgentSummary, sev: string, pg: number) => {
    setVulnsLoading(true);
    const p = new URLSearchParams({ agent_id: agent.agent_id, page: String(pg), size: "50" });
    if (sev !== "All") p.set("severity", sev);
    api.get<VulnsResponse>(`/wazuh/vuln-details?${p}`)
      .then(d => { setVulns(d); setVulnsLoading(false); })
      .catch(e => { setError(e.message); setVulnsLoading(false); });
  }, []);

  useEffect(() => {
    if (selectedAgent) { setPage(0); loadVulns(selectedAgent, sevFilter, 0); }
  }, [selectedAgent, sevFilter, loadVulns]);

  useEffect(() => {
    if (selectedAgent) loadVulns(selectedAgent, sevFilter, page);
  }, [page]);

  const totalPages = Math.max(1, Math.ceil(vulns.total / 50));

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"14px",height:"100%",minHeight:0 }}>
      {/* Header */}
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexWrap:"wrap",gap:"10px",flexShrink:0 }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Vulnerability Management</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Prioritised CVEs — Critical and High severity by default</p>
        </div>
        <button onClick={loadAgents} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      {error && <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical,flexShrink:0 }}>{error}</div>}

      <div style={{ display:"flex",gap:"12px",flex:1,minHeight:0,overflow:"hidden" }}>

        {/* Agent list */}
        <div style={{ width:"240px",flexShrink:0,display:"flex",flexDirection:"column",gap:"6px",overflowY:"auto" }}>
          <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,letterSpacing:"0.08em",textTransform:"uppercase",padding:"0 2px",marginBottom:"2px" }}>Agents</div>
          {agentsLoading ? (
            [1,2,3].map(i=><div key={i} style={{ height:"72px",background:C.card,borderRadius:"8px",border:`1px solid ${C.border}` }}/>)
          ) : agents.length === 0 ? (
            <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"20px 12px",textAlign:"center",fontSize:"11px",color:C.txMuted,lineHeight:1.6 }}>
              No vulnerability data.<br/>Enable the Wazuh vulnerability module on agents.
            </div>
          ) : agents.map(ag => {
            const isSelected = selectedAgent?.agent_id === ag.agent_id;
            return (
              <div key={ag.agent_id} onClick={() => { setSelectedAgent(ag); setDetail(null); }}
                style={{ background: isSelected ? `${C.accent}15` : C.card, border:`1px solid ${isSelected ? C.accent : C.border}`,borderRadius:"8px",padding:"10px 12px",cursor:"pointer",transition:"all 0.1s" }}>
                <div style={{ fontSize:"12px",fontWeight:600,color:C.txPrimary,marginBottom:"6px",whiteSpace:"nowrap",overflow:"hidden",textOverflow:"ellipsis" }}>{ag.agent_name}</div>
                <div style={{ display:"flex",gap:"4px",flexWrap:"wrap" }}>
                  {ag.critical > 0 && <CountPill n={ag.critical} col={C.critical}/>}
                  {ag.high > 0 && <CountPill n={ag.high} col={C.high}/>}
                  {ag.medium > 0 && <CountPill n={ag.medium} col={C.medium}/>}
                  {ag.low > 0 && <CountPill n={ag.low} col={C.low}/>}
                  {ag.total === 0 && <span style={{ fontSize:"10px",color:C.info }}>✓ Clean</span>}
                </div>
                {ag.total > 0 && <div style={{ fontSize:"10px",color:C.txMuted,marginTop:"4px" }}>{ag.total} total</div>}
              </div>
            );
          })}
        </div>

        {/* Main panel */}
        <div style={{ flex:1,display:"flex",flexDirection:"column",gap:"10px",minWidth:0,overflow:"hidden" }}>
          {selectedAgent ? (
            <>
              {/* Filter bar */}
              <div style={{ display:"flex",gap:"6px",flexShrink:0,flexWrap:"wrap",alignItems:"center" }}>
                <span style={{ fontSize:"11px",color:C.txMuted }}>Filter:</span>
                {(["Critical,High","Critical","High","Medium","Low","All"] as string[]).map(f => {
                  const isActive = sevFilter === f;
                  const col = f === "All" ? C.accent : f.includes(",") ? C.critical : (SEV_COLOR[f] ?? C.accent);
                  return (
                    <button key={f} onClick={() => { setSevFilter(f); setPage(0); setDetail(null); }}
                      style={{ padding:"4px 10px",borderRadius:"5px",border:`1px solid ${isActive?col:C.border}`,background:isActive?`${col}1a`:"transparent",color:isActive?col:C.txMuted,fontSize:"11px",fontWeight:isActive?700:400,cursor:"pointer",fontFamily:"inherit" }}>
                      {f === "Critical,High" ? "Critical + High" : f}
                    </button>
                  );
                })}
              </div>

              {/* Table + detail panel split */}
              <div style={{ flex:1,display:"flex",gap:"10px",minHeight:0,overflow:"hidden" }}>
                {/* Table */}
                <div style={{ flex:detail?2:1,background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",display:"flex",flexDirection:"column",minHeight:0,overflow:"hidden",transition:"flex 0.2s" }}>
                  {vulnsLoading ? (
                    <div style={{ padding:"20px",display:"flex",flexDirection:"column",gap:"8px" }}>
                      {[1,2,3,4,5].map(i=><div key={i} style={{ height:"36px",borderRadius:"4px",background:C.secondary }}/>)}
                    </div>
                  ) : vulns.hits.length === 0 ? (
                    <div style={{ padding:"48px 24px",textAlign:"center" }}>
                      <Bug size={28} style={{ color:`${C.info}60`,display:"block",margin:"0 auto 10px" }}/>
                      <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"4px" }}>No Vulnerabilities Found</div>
                      <div style={{ fontSize:"11px",color:C.txMuted }}>
                        {sevFilter !== "All" ? `No ${sevFilter} vulnerabilities on this agent.` : "This agent has no detected vulnerabilities."}
                      </div>
                    </div>
                  ) : (
                    <>
                      <div style={{ overflowY:"auto",flex:1 }}>
                        <table className="tbl">
                          <thead><tr><th>CVE ID</th><th>Severity</th><th>CVSS</th><th>Package</th><th>Title / Description</th><th></th></tr></thead>
                          <tbody>
                            {vulns.hits.map(v => {
                              const sev = v.vulnerability.severity ?? "Unknown";
                              const score = v.vulnerability.score?.base;
                              const isSelected = detail?._id === v._id;
                              const title = v.enrichment?.curated ? v.enrichment.title : v.vulnerability.description;
                              return (
                                <tr key={v._id} onClick={() => setDetail(isSelected ? null : v)}
                                  style={{ cursor:"pointer", background: isSelected ? `${C.accent}10` : "transparent" }}>
                                  <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:C.accent,fontWeight:700 }}>{v.vulnerability.id||"—"}</span></td>
                                  <td><SevBadge sev={sev}/></td>
                                  <td><span style={{ fontFamily:"monospace",fontSize:"11px",color:score&&score>=7?C.high:C.txMuted }}>{score!=null?score.toFixed(1):"—"}</span></td>
                                  <td>
                                    <div style={{ fontSize:"11px",color:C.txSecondary }}>{v.vulnerability.package?.name||"—"}</div>
                                    <div style={{ fontSize:"10px",color:C.txMuted,fontFamily:"monospace" }}>{v.vulnerability.package?.version||""}</div>
                                  </td>
                                  <td style={{ maxWidth:"260px" }}>
                                    <div style={{ fontSize:"11px",color:C.txPrimary,fontWeight:600,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" }}>
                                      {title||"—"}
                                    </div>
                                  </td>
                                  <td><ChevronRight size={12} style={{ color:C.txMuted }}/></td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                      {vulns.total > 50 && (
                        <div style={{ padding:"8px 14px",borderTop:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"center",flexShrink:0 }}>
                          <span style={{ fontSize:"11px",color:C.txMuted }}>Page {page+1}/{totalPages} — {vulns.total} total</span>
                          <div style={{ display:"flex",gap:"6px" }}>
                            <button onClick={() => setPage(p=>Math.max(0,p-1))} disabled={page===0} style={{ padding:"4px 10px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"5px",color:page===0?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page===0?"default":"pointer",fontFamily:"inherit" }}>Prev</button>
                            <button onClick={() => setPage(p=>Math.min(totalPages-1,p+1))} disabled={page>=totalPages-1} style={{ padding:"4px 10px",background:C.secondary,border:`1px solid ${C.border}`,borderRadius:"5px",color:page>=totalPages-1?C.txMuted:C.txPrimary,fontSize:"11px",cursor:page>=totalPages-1?"default":"pointer",fontFamily:"inherit" }}>Next</button>
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>

                {/* Detail panel */}
                {detail && (
                  <div style={{ flex:3,background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",display:"flex",flexDirection:"column",minHeight:0,overflow:"hidden" }}>
                    <div style={{ padding:"14px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexShrink:0 }}>
                      <div>
                        <div style={{ display:"flex",alignItems:"center",gap:"8px",marginBottom:"4px" }}>
                          <span style={{ fontFamily:"monospace",fontSize:"14px",fontWeight:800,color:C.accent }}>{detail.vulnerability.id}</span>
                          <SevBadge sev={detail.vulnerability.severity}/>
                          {detail.vulnerability.score?.base != null && (
                            <span style={{ fontFamily:"monospace",fontSize:"11px",color:C.txMuted }}>CVSS {detail.vulnerability.score.base.toFixed(1)}</span>
                          )}
                        </div>
                        <div style={{ fontSize:"12px",color:C.txPrimary,fontWeight:600 }}>
                          {detail.enrichment?.curated ? detail.enrichment.title : detail.vulnerability.description || detail.vulnerability.id}
                        </div>
                      </div>
                      <button onClick={()=>setDetail(null)} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted,padding:"2px",flexShrink:0 }}><X size={14}/></button>
                    </div>

                    <div style={{ flex:1,overflowY:"auto",padding:"16px" }}>
                      {/* Package info */}
                      {detail.vulnerability.package?.name && (
                        <div style={{ background:C.secondary,borderRadius:"6px",padding:"10px 12px",marginBottom:"14px" }}>
                          <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,textTransform:"uppercase",letterSpacing:"0.06em",marginBottom:"6px" }}>Affected Package</div>
                          <div style={{ display:"flex",gap:"16px",flexWrap:"wrap" }}>
                            <div><span style={{ fontSize:"10px",color:C.txMuted }}>Package</span><div style={{ fontSize:"12px",color:C.txPrimary,fontWeight:600 }}>{detail.vulnerability.package.name}</div></div>
                            <div><span style={{ fontSize:"10px",color:C.txMuted }}>Installed Version</span><div style={{ fontFamily:"monospace",fontSize:"12px",color:C.critical }}>{detail.vulnerability.package.version||"—"}</div></div>
                            {detail.vulnerability.package.architecture && <div><span style={{ fontSize:"10px",color:C.txMuted }}>Arch</span><div style={{ fontSize:"12px",color:C.txMuted }}>{detail.vulnerability.package.architecture}</div></div>}
                          </div>
                        </div>
                      )}

                      {/* Why it matters / Description */}
                      {(detail.enrichment?.why_it_matters || detail.vulnerability.description) && (
                        <div style={{ marginBottom:"14px" }}>
                          <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,textTransform:"uppercase",letterSpacing:"0.06em",marginBottom:"6px" }}>
                            {detail.enrichment?.why_it_matters ? "Why It Matters" : "Description"}
                          </div>
                          <div style={{ fontSize:"12px",color:C.txSecondary,lineHeight:"1.65",padding:"10px 12px",background:`${C.critical}08`,border:`1px solid ${C.critical}20`,borderRadius:"6px" }}>
                            {detail.enrichment?.why_it_matters || detail.vulnerability.description}
                          </div>
                        </div>
                      )}

                      {/* How to fix — always shown */}
                      <div style={{ marginBottom:"14px" }}>
                        <div style={{ fontSize:"10px",fontWeight:700,color:C.txMuted,textTransform:"uppercase",letterSpacing:"0.06em",marginBottom:"6px" }}>How to Fix</div>
                        <div style={{ background:`${C.info}08`,border:`1px solid ${C.info}25`,borderRadius:"6px",padding:"10px 12px" }}>
                          {detail.enrichment?.remediation ? (
                            detail.enrichment.remediation.split(/\n|\d+\.\s/).filter(Boolean).map((step, i) => (
                              <div key={i} style={{ display:"flex",gap:"8px",marginBottom:"6px",fontSize:"12px",color:C.txSecondary,lineHeight:"1.55" }}>
                                <span style={{ color:C.info,fontWeight:700,flexShrink:0,marginTop:"1px" }}>{i+1}.</span>
                                <span>{step.trim()}</span>
                              </div>
                            ))
                          ) : (
                            <div style={{ display:"flex",flexDirection:"column",gap:"6px" }}>
                              <div style={{ display:"flex",gap:"8px",fontSize:"12px",color:C.txSecondary,lineHeight:"1.55" }}>
                                <span style={{ color:C.info,fontWeight:700,flexShrink:0 }}>1.</span>
                                <span>Update <strong style={{ color:C.txPrimary }}>{detail.vulnerability.package?.name || "the affected package"}</strong> to the latest patched version available from your vendor.</span>
                              </div>
                              <div style={{ display:"flex",gap:"8px",fontSize:"12px",color:C.txSecondary,lineHeight:"1.55" }}>
                                <span style={{ color:C.info,fontWeight:700,flexShrink:0 }}>2.</span>
                                <span>Apply all pending OS and application security patches. Use your package manager (<code style={{ fontSize:"10px",background:C.secondary,padding:"1px 4px",borderRadius:"3px" }}>apt upgrade</code>, <code style={{ fontSize:"10px",background:C.secondary,padding:"1px 4px",borderRadius:"3px" }}>yum update</code>, Windows Update) to pull in the fix.</span>
                              </div>
                              <div style={{ display:"flex",gap:"8px",fontSize:"12px",color:C.txSecondary,lineHeight:"1.55" }}>
                                <span style={{ color:C.info,fontWeight:700,flexShrink:0 }}>3.</span>
                                <span>If upgrading is not immediately possible, check the NVD reference below for vendor-specific workarounds or mitigations.</span>
                              </div>
                            </div>
                          )}
                        </div>
                      </div>

                      {/* Dates */}
                      <div style={{ display:"flex",gap:"16px",flexWrap:"wrap",marginBottom:"14px" }}>
                        {detail.vulnerability.published_at && (
                          <div><span style={{ fontSize:"10px",color:C.txMuted }}>Published</span><div style={{ fontSize:"11px",fontFamily:"monospace",color:C.txSecondary }}>{detail.vulnerability.published_at.slice(0,10)}</div></div>
                        )}
                        {detail.vulnerability.detected_at && (
                          <div><span style={{ fontSize:"10px",color:C.txMuted }}>Detected</span><div style={{ fontSize:"11px",fontFamily:"monospace",color:C.txSecondary }}>{detail.vulnerability.detected_at.slice(0,10)}</div></div>
                        )}
                      </div>

                      {/* NVD Reference */}
                      {detail.vulnerability.reference && (
                        <a href={detail.vulnerability.reference} target="_blank" rel="noreferrer"
                          style={{ display:"inline-flex",alignItems:"center",gap:"6px",padding:"7px 12px",background:`${C.accent}12`,border:`1px solid ${C.accent}30`,borderRadius:"6px",fontSize:"11px",fontWeight:600,color:C.accent,textDecoration:"none" }}>
                          <ExternalLink size={12}/> View full details &amp; patch info on NVD
                        </a>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </>
          ) : (
            <div style={{ flex:1,display:"flex",alignItems:"center",justifyContent:"center",background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
              <div style={{ textAlign:"center",color:C.txMuted,fontSize:"12px" }}>
                <Bug size={28} style={{ display:"block",margin:"0 auto 10px",color:`${C.accent}50` }}/>
                Select an agent to view its vulnerabilities
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
