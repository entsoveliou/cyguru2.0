"use client";
import { useEffect, useState, useMemo } from "react";
import { Shield, RefreshCw, Search, ExternalLink, Clock, X, ChevronDown, ChevronUp } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

const TACTIC_COLORS: Record<string, string> = {
  "reconnaissance":        "#6366F1",
  "resource-development":  "#8B5CF6",
  "initial-access":        "#EC4899",
  "execution":             "#EF4444",
  "persistence":           "#F97316",
  "privilege-escalation":  "#F59E0B",
  "defense-evasion":       "#EAB308",
  "credential-access":     "#84CC16",
  "discovery":             "#22C55E",
  "lateral-movement":      "#10B981",
  "collection":            "#14B8A6",
  "command-and-control":   "#06B6D4",
  "exfiltration":          "#3B82F6",
  "impact":                "#EF4444",
};

function tacticColor(slug: string): string {
  return TACTIC_COLORS[slug?.toLowerCase()] ?? C.accent;
}

// Wazuh API returns technique.tactics as either strings or {id, name} objects
function normalizeTacticEntry(t: unknown): string {
  if (typeof t === "string") return t.toLowerCase().replace(/\s+/g, "-");
  if (t && typeof t === "object") {
    const o = t as Record<string, string>;
    return (o.name ?? o.id ?? "").toLowerCase().replace(/\s+/g, "-");
  }
  return "";
}

type Tab = "tactics" | "techniques" | "groups" | "software" | "mitigations";

interface MitreItem {
  id: string;
  external_id?: string;  // T#### from backend normalization
  url?: string;
  name: string;
  description?: string;
  tactics?: string[];    // normalized to short_name slugs by backend
  platforms?: string[];
  type?: string;
  references?: { url?: string; external_id?: string; source_name?: string }[];
  short_name?: string;
}

interface MitreData {
  tactics: MitreItem[];
  techniques: MitreItem[];
  groups: MitreItem[];
  software: MitreItem[];
  mitigations: MitreItem[];
  from_cache: boolean;
  cached_at?: string;
  ttl_seconds?: number;
}

function truncate(text: string, n = 180): string {
  return text && text.length > n ? text.slice(0, n) + "…" : (text ?? "");
}

function MitreRef({ item }: { item: MitreItem }) {
  // Prefer the backend-extracted external_id (T####) and url, fall back to references
  const extId = item.external_id ?? item.references?.find(r => r.source_name === "mitre-attack")?.external_id ?? item.id;
  const url = item.url ?? item.references?.find(r => r.source_name === "mitre-attack")?.url;
  if (!url) return <span style={{ fontFamily:"monospace",fontSize:"10px",color:C.txMuted }}>{extId}</span>;
  return (
    <a href={url} target="_blank" rel="noreferrer"
       style={{ display:"inline-flex",alignItems:"center",gap:"3px",fontFamily:"monospace",fontSize:"10px",color:C.accent,textDecoration:"none" }}
       onClick={e=>e.stopPropagation()}>
      {extId} <ExternalLink size={9}/>
    </a>
  );
}

function ItemCard({ item, colorKey }: { item: MitreItem; colorKey?: string }) {
  const [open, setOpen] = useState(false);
  const col = colorKey ? tacticColor(colorKey) : C.accent;
  const tactics = item.tactics ?? [];
  return (
    <div onClick={() => setOpen(o => !o)}
      style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"12px 14px",cursor:"pointer",transition:"border-color 0.15s" }}
      onMouseEnter={e=>(e.currentTarget as HTMLDivElement).style.borderColor=col}
      onMouseLeave={e=>(e.currentTarget as HTMLDivElement).style.borderColor=C.border}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",gap:"8px" }}>
        <div style={{ flex:1,minWidth:0 }}>
          <div style={{ display:"flex",alignItems:"center",gap:"8px",flexWrap:"wrap" }}>
            <span style={{ fontWeight:700,fontSize:"13px",color:C.txPrimary }}>{item.name}</span>
            <MitreRef item={item}/>
            {item.type && (
              <span style={{ fontSize:"9px",padding:"1px 6px",borderRadius:"3px",background:`${C.medium}18`,color:C.medium,fontWeight:600,textTransform:"uppercase" }}>{item.type}</span>
            )}
          </div>
          {tactics.length > 0 && (
            <div style={{ display:"flex",gap:"4px",flexWrap:"wrap",marginTop:"5px" }}>
              {tactics.map(t => (
                <span key={t} style={{ fontSize:"9px",padding:"2px 6px",borderRadius:"3px",background:`${tacticColor(t)}18`,color:tacticColor(t),fontWeight:600 }}>{t}</span>
              ))}
            </div>
          )}
          {item.platforms && item.platforms.length > 0 && (
            <div style={{ display:"flex",gap:"4px",flexWrap:"wrap",marginTop:"5px" }}>
              {item.platforms.map(p => (
                <span key={p} style={{ fontSize:"9px",padding:"1px 5px",borderRadius:"3px",background:C.border,color:C.txMuted }}>{p}</span>
              ))}
            </div>
          )}
        </div>
        <div style={{ color:C.txMuted,flexShrink:0 }}>
          {open ? <ChevronUp size={13}/> : <ChevronDown size={13}/>}
        </div>
      </div>
      <div style={{ fontSize:"11px",color:C.txSecondary,marginTop:"7px",lineHeight:1.6 }}>
        {open ? (item.description ?? "No description available.") : truncate(item.description ?? "")}
      </div>
    </div>
  );
}

function TacticCard({ item }: { item: MitreItem }) {
  const col = tacticColor(item.name.toLowerCase().replace(/\s+/g, "-"));
  const ref = item.references?.[0];
  return (
    <div style={{ background:C.card,border:`2px solid ${col}30`,borderRadius:"8px",padding:"14px 16px",borderTop:`3px solid ${col}` }}>
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",gap:"8px",marginBottom:"8px" }}>
        <span style={{ fontWeight:700,fontSize:"13px",color:C.txPrimary }}>{item.name}</span>
        {ref?.url && (
          <a href={ref.url} target="_blank" rel="noreferrer"
             style={{ display:"flex",alignItems:"center",gap:"3px",fontSize:"10px",color:col,fontFamily:"monospace",textDecoration:"none" }}>
            {ref.external_id} <ExternalLink size={9}/>
          </a>
        )}
      </div>
      <div style={{ fontSize:"11px",color:C.txSecondary,lineHeight:1.6 }}>
        {truncate(item.description ?? "", 240)}
      </div>
    </div>
  );
}

export default function MitrePage() {
  const [data, setData]       = useState<MitreData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [tab, setTab]         = useState<Tab>("techniques");
  const [tacticFilter, setTacticFilter] = useState<string>("");
  const [search, setSearch]   = useState("");
  const [q, setQ]             = useState("");

  function load(force = false) {
    setLoading(true); setError("");
    api.get<MitreData>(`/wazuh/mitre${force ? "?force_refresh=true" : ""}`)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }
  useEffect(() => { load(); }, []);

  const items: MitreItem[] = useMemo(() => {
    if (!data) return [];
    const pool = data[tab] ?? [];
    let filtered = pool;
    if (tab === "techniques" && tacticFilter) {
      filtered = filtered.filter(i => (i.tactics ?? []).includes(tacticFilter));
    }
    if (q) {
      const lq = q.toLowerCase();
      filtered = filtered.filter(i =>
        i.name?.toLowerCase().includes(lq) ||
        i.description?.toLowerCase().includes(lq) ||
        i.id?.toLowerCase().includes(lq) ||
        i.references?.some(r => r.external_id?.toLowerCase().includes(lq))
      );
    }
    return filtered;
  }, [data, tab, tacticFilter, q]);

  const ttlMin = data?.ttl_seconds ? Math.ceil(data.ttl_seconds / 60) : null;

  const TAB_LABELS: { key: Tab; label: string; count: (d: MitreData) => number }[] = [
    { key:"techniques",  label:"Techniques",    count:d=>d.techniques.length },
    { key:"tactics",     label:"Tactics",       count:d=>d.tactics.length },
    { key:"groups",      label:"Threat Groups", count:d=>d.groups.length },
    { key:"software",    label:"Software",      count:d=>d.software.length },
    { key:"mitigations", label:"Mitigations",   count:d=>d.mitigations.length },
  ];

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"12px",height:"calc(100vh - 60px)",overflow:"hidden" }}>
      {/* Header */}
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexWrap:"wrap",gap:"10px",flexShrink:0 }}>
        <div style={{ display:"flex",alignItems:"center",gap:"12px" }}>
          <div style={{ width:"38px",height:"38px",borderRadius:"10px",background:`${C.accent}18`,border:`1px solid ${C.accent}30`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>
            <Shield size={20} style={{ color:C.accent }}/>
          </div>
          <div>
            <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>MITRE ATT&amp;CK</h1>
            <p style={{ fontSize:"12px",color:C.txMuted,margin:0 }}>Encyclopedia — data sourced from Wazuh Manager</p>
          </div>
        </div>
        <div style={{ display:"flex",gap:"8px",alignItems:"center" }}>
          {data?.from_cache && ttlMin !== null && (
            <div style={{ display:"flex",alignItems:"center",gap:"5px",fontSize:"10px",color:C.txMuted }}>
              <Clock size={11}/> Cached · {ttlMin}m left
            </div>
          )}
          <button onClick={()=>load(true)} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
            <RefreshCw size={12}/> Refresh
          </button>
        </div>
      </div>

      {/* Stats strip / tab switcher */}
      {data && (
        <div style={{ display:"flex",gap:"10px",flexShrink:0,flexWrap:"wrap" }}>
          {TAB_LABELS.map(t => (
            <div key={t.key} onClick={()=>{ setTab(t.key); setTacticFilter(""); setQ(""); setSearch(""); }}
              style={{ padding:"8px 14px",background:tab===t.key?`${C.accent}18`:C.card,border:`1px solid ${tab===t.key?C.accent:C.border}`,borderRadius:"7px",cursor:"pointer",textAlign:"center",minWidth:"80px" }}>
              <div style={{ fontSize:"16px",fontWeight:800,color:tab===t.key?C.accent:C.txPrimary,fontFamily:"monospace" }}>{t.count(data)}</div>
              <div style={{ fontSize:"10px",color:tab===t.key?C.accent:C.txMuted,fontWeight:600 }}>{t.label}</div>
            </div>
          ))}
        </div>
      )}

      {error && (
        <div style={{ background:"#EF44441a",border:"1px solid #EF444440",borderRadius:"6px",padding:"10px 14px",fontSize:"12px",color:C.critical,flexShrink:0 }}>{error}</div>
      )}

      {/* Body */}
      <div style={{ flex:1,display:"flex",gap:"12px",minHeight:0 }}>
        {/* Left rail — tactic filter (only on techniques tab) */}
        {tab === "techniques" && data && (
          <div style={{ width:"200px",flexShrink:0,display:"flex",flexDirection:"column",gap:"4px",overflowY:"auto" }}>
            <div style={{ fontSize:"10px",color:C.txMuted,fontWeight:700,letterSpacing:"0.08em",textTransform:"uppercase" as const,padding:"4px 8px" }}>Filter by Tactic</div>
            <button onClick={()=>setTacticFilter("")}
              style={{ padding:"5px 10px",textAlign:"left" as const,borderRadius:"5px",border:`1px solid ${!tacticFilter?C.accent:C.border}`,background:!tacticFilter?`${C.accent}18`:"transparent",color:!tacticFilter?C.accent:C.txMuted,fontSize:"11px",fontWeight:!tacticFilter?700:400,cursor:"pointer",fontFamily:"inherit" }}>
              All Tactics <span style={{ float:"right" as const,color:C.txMuted,fontFamily:"monospace" }}>{data.techniques.length}</span>
            </button>
            {data.tactics.map(t => {
              const slug = t.short_name ?? t.name.toLowerCase().replace(/\s+/g, "-");
              const col = tacticColor(slug);
              const count = data.techniques.filter(x => (x.tactics ?? []).includes(slug)).length;
              return (
                <button key={t.id} onClick={()=>setTacticFilter(tacticFilter===slug?"":slug)}
                  style={{ padding:"5px 10px",textAlign:"left" as const,borderRadius:"5px",border:`1px solid ${tacticFilter===slug?col:C.border}`,background:tacticFilter===slug?`${col}18`:"transparent",color:tacticFilter===slug?col:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit",display:"flex",justifyContent:"space-between",alignItems:"center" }}>
                  <span style={{ overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap" as const,flex:1 }}>{t.name}</span>
                  <span style={{ color:C.txMuted,fontFamily:"monospace",fontSize:"10px",flexShrink:0,marginLeft:"4px" }}>{count}</span>
                </button>
              );
            })}
          </div>
        )}

        {/* Main content */}
        <div style={{ flex:1,display:"flex",flexDirection:"column",gap:"10px",minWidth:0,minHeight:0 }}>
          {/* Search bar */}
          <div style={{ display:"flex",alignItems:"center",gap:"6px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",padding:"7px 12px",flexShrink:0 }}>
            <Search size={13} style={{ color:C.txMuted,flexShrink:0 }}/>
            <input value={search} onChange={e=>setSearch(e.target.value)}
              onKeyDown={e=>{ if(e.key==="Enter") setQ(search); }}
              placeholder={`Search ${tab} by name, ID, or description… (Enter)`}
              style={{ background:"transparent",border:"none",outline:"none",fontSize:"12px",color:C.txPrimary,fontFamily:"inherit",flex:1 }}/>
            {(q || search) && (
              <button onClick={()=>{ setSearch(""); setQ(""); }} style={{ background:"transparent",border:"none",cursor:"pointer",color:C.txMuted,display:"flex",padding:0 }}><X size={12}/></button>
            )}
            {items.length > 0 && <span style={{ fontSize:"10px",color:C.txMuted,whiteSpace:"nowrap" as const }}>{items.length} items</span>}
          </div>

          {/* Item list */}
          <div style={{ flex:1,overflowY:"auto",display:"flex",flexDirection:"column",gap:"8px" }}>
            {loading ? (
              [...Array(6)].map((_,i) => (
                <div key={i} style={{ height:"80px",borderRadius:"8px",background:C.card,animation:"pulse-dot 1.5s ease-in-out infinite" }}/>
              ))
            ) : items.length === 0 ? (
              <div style={{ textAlign:"center",padding:"60px 24px" }}>
                <Shield size={28} style={{ color:`${C.accent}50`,display:"block",margin:"0 auto 10px" }}/>
                <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>No Results</div>
                <div style={{ fontSize:"12px",color:C.txMuted }}>Try a different search term or tactic filter.</div>
              </div>
            ) : tab === "tactics" ? (
              <div style={{ display:"grid",gridTemplateColumns:"repeat(2,1fr)",gap:"10px" }}>
                {items.map(item => <TacticCard key={item.id} item={item}/>)}
              </div>
            ) : (
              items.map(item => {
                const colorKey = tab === "techniques" ? (item.tactics?.[0] ?? "") : "";
                return <ItemCard key={item.id} item={item} colorKey={colorKey}/>;
              })
            )}
          </div>
        </div>
      </div>

      {data?.cached_at && (
        <div style={{ fontSize:"10px",color:C.txMuted,textAlign:"right" as const,flexShrink:0 }}>
          Last fetched {new Date(data.cached_at).toLocaleString()} · <span style={{ cursor:"pointer",color:C.accent }} onClick={()=>load(true)}>force refresh</span>
        </div>
      )}
    </div>
  );
}
