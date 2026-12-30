"use client";
import { useEffect, useState } from "react";
import { X, Loader2 } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D", secondary:"#182438", border:"#243247", critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6", healthy:"#22C55E", accent:"#3B82F6", txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B" };

function levelColor(l: number) { return l >= 13 ? C.critical : l >= 10 ? C.high : l >= 7 ? C.medium : C.low; }
function levelLabel(l: number) { return l >= 13 ? "Critical" : l >= 10 ? "High" : l >= 7 ? "Medium" : "Low"; }

function JsonTree({ data, depth = 0 }: { data: unknown; depth?: number }) {
  const [collapsed, setCollapsed] = useState(depth > 1);
  if (data === null || data === undefined) return <span style={{ color: C.txMuted }}>null</span>;
  if (typeof data === "boolean") return <span style={{ color: "#A78BFA" }}>{String(data)}</span>;
  if (typeof data === "number") return <span style={{ color: C.low }}>{data}</span>;
  if (typeof data === "string") return <span style={{ color: C.healthy, wordBreak: "break-all" }}>"{data}"</span>;
  if (Array.isArray(data)) {
    if (data.length === 0) return <span style={{ color: C.txMuted }}>[]</span>;
    return (
      <span>
        <button onClick={() => setCollapsed(c => !c)} style={{ background: "none", border: "none", color: C.accent, cursor: "pointer", fontSize: "11px", padding: "0 2px" }}>
          {collapsed ? `[+${data.length}]` : "[-]"}
        </button>
        {!collapsed && (
          <div style={{ paddingLeft: "16px", borderLeft: `1px solid ${C.border}` }}>
            {data.map((v, i) => (
              <div key={i}><span style={{ color: C.txMuted, fontSize: "10px" }}>{i}: </span><JsonTree data={v} depth={depth + 1} /></div>
            ))}
          </div>
        )}
      </span>
    );
  }
  if (typeof data === "object") {
    const entries = Object.entries(data as Record<string, unknown>);
    if (entries.length === 0) return <span style={{ color: C.txMuted }}>{"{}"}</span>;
    return (
      <span>
        <button onClick={() => setCollapsed(c => !c)} style={{ background: "none", border: "none", color: C.accent, cursor: "pointer", fontSize: "11px", padding: "0 2px" }}>
          {collapsed ? `{+${entries.length}}` : "{-}"}
        </button>
        {!collapsed && (
          <div style={{ paddingLeft: "16px", borderLeft: `1px solid ${C.border}` }}>
            {entries.map(([k, v]) => (
              <div key={k} style={{ marginBottom: "2px" }}>
                <span style={{ color: C.txSecondary, fontSize: "11px" }}>{k}: </span>
                <JsonTree data={v} depth={depth + 1} />
              </div>
            ))}
          </div>
        )}
      </span>
    );
  }
  return <span style={{ color: C.txPrimary }}>{String(data)}</span>;
}

interface AlertDrawerProps {
  alertId: string | null;
  onClose: () => void;
}

export default function AlertDrawer({ alertId, onClose }: AlertDrawerProps) {
  const [doc, setDoc] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!alertId) { setDoc(null); return; }
    setLoading(true);
    api.get<Record<string, unknown>>(`/wazuh/alerts/${alertId}`)
      .then(d => { setDoc(d); setLoading(false); })
      .catch(() => { setDoc(null); setLoading(false); });
  }, [alertId]);

  if (!alertId) return null;

  const rule = doc?.rule as Record<string, unknown> | undefined;
  const agent = doc?.agent as Record<string, unknown> | undefined;
  const level = rule?.level as number | undefined;

  return (
    <>
      <div onClick={onClose} style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.6)", zIndex: 1000 }} />
      <div style={{ position: "fixed", right: 0, top: 0, bottom: 0, width: "620px", maxWidth: "95vw", background: C.card, borderLeft: `1px solid ${C.border}`, zIndex: 1001, display: "flex", flexDirection: "column" }}>
        <div style={{ padding: "14px 18px", borderBottom: `1px solid ${C.border}`, display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexShrink: 0 }}>
          <div style={{ flex: 1, minWidth: 0, paddingRight: "12px" }}>
            <div style={{ fontSize: "13px", fontWeight: 700, color: C.txPrimary, lineHeight: 1.4 }}>{rule?.description as string || "Alert Detail"}</div>
            <div style={{ fontSize: "11px", color: C.txMuted, marginTop: "3px" }}>
              {level !== undefined && <span style={{ color: levelColor(level), marginRight: "8px" }}>● {levelLabel(level)} ({level})</span>}
              Rule {rule?.id as string} · Agent: {agent?.name as string || "—"} ({agent?.ip as string || "—"})
            </div>
          </div>
          <button onClick={onClose} style={{ background: "transparent", border: "none", cursor: "pointer", color: C.txMuted, padding: "2px", display: "flex", flexShrink: 0 }}><X size={16} /></button>
        </div>

        <div style={{ flex: 1, overflowY: "auto", padding: "16px 18px", fontFamily: "monospace", fontSize: "11px", lineHeight: "1.7" }}>
          {loading && (
            <div style={{ textAlign: "center", padding: "60px", color: C.txMuted, display: "flex", flexDirection: "column", alignItems: "center", gap: "10px" }}>
              <Loader2 size={22} style={{ color: C.accent }} />
              <span>Loading alert document…</span>
            </div>
          )}
          {!loading && doc && (
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
                {([
                  ["Timestamp", doc["@timestamp"] as string],
                  ["Index", doc._index as string || "—"],
                  ["Alert ID", doc._id as string],
                  ["Location", doc.location as string || "—"],
                ] as [string, string][]).map(([k, v]) => (
                  <div key={k} style={{ background: C.secondary, borderRadius: "5px", padding: "8px 10px" }}>
                    <div style={{ color: C.txMuted, fontSize: "10px", marginBottom: "2px", textTransform: "uppercase", letterSpacing: "0.06em" }}>{k}</div>
                    <div style={{ color: C.txPrimary, wordBreak: "break-all", fontSize: "11px" }}>{v}</div>
                  </div>
                ))}
              </div>
              <div style={{ background: C.secondary, borderRadius: "6px", padding: "12px 14px" }}>
                <div style={{ color: C.txMuted, fontSize: "10px", marginBottom: "10px", fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase" }}>Full Document</div>
                <JsonTree data={doc} depth={0} />
              </div>
            </div>
          )}
          {!loading && !doc && alertId && (
            <div style={{ textAlign: "center", padding: "60px", color: C.txMuted }}>Alert not found or connection error.</div>
          )}
        </div>
      </div>
    </>
  );
}
