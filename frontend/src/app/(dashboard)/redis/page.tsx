"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import { Database, RefreshCw, Trash2, Search, X, AlertTriangle, ChevronDown, ChevronRight } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface RedisInfo {
  version: string;
  uptime_seconds: number;
  connected_clients: number;
  used_memory_human: string;
  used_memory_peak_human: string;
  hit_rate: number;
  total_keys: number;
  keyspace_hits: number;
  keyspace_misses: number;
  total_commands_processed: number;
  instantaneous_ops_per_sec: number;
  expired_keys: number;
  evicted_keys: number;
  role: string;
}

interface RedisKey {
  key: string;
  type: string;
  ttl: number;
  preview: string;
}

interface KeyValue {
  key: string;
  type: string;
  value: unknown;
  ttl: number;
}

const TYPE_COLOR: Record<string, string> = {
  string: "#3B82F6", hash: "#F59E0B", list: "#22C55E",
  set: "#F97316", zset: "#A855F7",
};

function uptime(s: number) {
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s/60)}m`;
  if (s < 86400) return `${Math.floor(s/3600)}h ${Math.floor((s%3600)/60)}m`;
  return `${Math.floor(s/86400)}d ${Math.floor((s%86400)/3600)}h`;
}

function StatCard({ label, value, sub, color }: { label: string; value: string | number; sub?: string; color?: string }) {
  return (
    <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px", padding: "14px 16px" }}>
      <div style={{ fontSize: "10px", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.07em", color: C.txMuted, marginBottom: "6px" }}>{label}</div>
      <div style={{ fontSize: "20px", fontWeight: 800, color: color ?? C.txPrimary, fontFamily: "monospace" }}>{value}</div>
      {sub && <div style={{ fontSize: "10px", color: C.txMuted, marginTop: "3px" }}>{sub}</div>}
    </div>
  );
}

export default function RedisPage() {
  const [info, setInfo]           = useState<RedisInfo | null>(null);
  const [keys, setKeys]           = useState<RedisKey[]>([]);
  const [totalKeys, setTotalKeys] = useState(0);
  const [pattern, setPattern]     = useState("*");
  const [input, setInput]         = useState("*");
  const [loading, setLoading]     = useState(true);
  const [keysLoading, setKeysLoading] = useState(false);
  const [error, setError]         = useState("");
  const [expanded, setExpanded]   = useState<string | null>(null);
  const [keyValue, setKeyValue]   = useState<KeyValue | null>(null);
  const [kvLoading, setKvLoading] = useState(false);
  const [deleting, setDeleting]   = useState<string | null>(null);
  const [flushConfirm, setFlushConfirm] = useState(false);
  const [flushing, setFlushing]   = useState(false);
  const isMounted = useRef(true);

  useEffect(() => { return () => { isMounted.current = false; }; }, []);

  const fetchInfo = useCallback(() => {
    api.get<RedisInfo>("/redis/info")
      .then(d => { if (isMounted.current) setInfo(d); })
      .catch(e => { if (isMounted.current) setError(e.message); });
  }, []);

  const fetchKeys = useCallback((pat: string) => {
    setKeysLoading(true);
    api.get<{ keys: RedisKey[]; total: number }>(`/redis/keys?pattern=${encodeURIComponent(pat)}`)
      .then(d => {
        if (!isMounted.current) return;
        setKeys(d.keys);
        setTotalKeys(d.total);
        setKeysLoading(false);
      })
      .catch(e => {
        if (!isMounted.current) return;
        setError(e.message);
        setKeysLoading(false);
      });
  }, []);

  const refresh = useCallback(() => {
    setLoading(true); setError("");
    fetchInfo();
    fetchKeys(pattern);
    setLoading(false);
  }, [fetchInfo, fetchKeys, pattern]);

  useEffect(() => {
    setLoading(true);
    Promise.all([
      api.get<RedisInfo>("/redis/info").then(d => setInfo(d)),
      api.get<{ keys: RedisKey[]; total: number }>(`/redis/keys?pattern=*`).then(d => { setKeys(d.keys); setTotalKeys(d.total); }),
    ])
      .catch(e => setError(e.message))
      .finally(() => { if (isMounted.current) setLoading(false); });
  }, []);

  function applyPattern() {
    setPattern(input);
    fetchKeys(input);
  }

  function toggleExpand(key: string) {
    if (expanded === key) { setExpanded(null); setKeyValue(null); return; }
    setExpanded(key);
    setKvLoading(true);
    api.get<KeyValue>(`/redis/keys/${encodeURIComponent(key)}/value`)
      .then(d => { if (isMounted.current) { setKeyValue(d); setKvLoading(false); } })
      .catch(() => { if (isMounted.current) setKvLoading(false); });
  }

  function deleteKey(key: string) {
    setDeleting(key);
    api.delete(`/redis/keys/${encodeURIComponent(key)}`)
      .then(() => {
        if (!isMounted.current) return;
        setKeys(ks => ks.filter(k => k.key !== key));
        setTotalKeys(t => t - 1);
        if (expanded === key) { setExpanded(null); setKeyValue(null); }
        setDeleting(null);
      })
      .catch(e => { if (isMounted.current) { setError(e.message); setDeleting(null); } });
  }

  function flushAll() {
    setFlushing(true);
    api.post("/redis/flush", {})
      .then(() => { if (isMounted.current) { setKeys([]); setTotalKeys(0); setFlushConfirm(false); setFlushing(false); fetchInfo(); } })
      .catch(e => { if (isMounted.current) { setError(e.message); setFlushing(false); setFlushConfirm(false); } });
  }

  if (loading) {
    return (
      <div style={{ padding: "20px 24px" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          {[1,2,3].map(i => <div key={i} style={{ height: "60px", borderRadius: "8px", background: C.card, animation: "pulse-dot 1.5s ease-in-out infinite" }} />)}
        </div>
      </div>
    );
  }

  return (
    <div style={{ padding: "20px 24px", display: "flex", flexDirection: "column", gap: "16px" }}>

      {/* Header */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "10px" }}>
        <div>
          <h1 style={{ fontSize: "17px", fontWeight: 800, color: C.txPrimary, margin: 0, display: "flex", alignItems: "center", gap: "8px" }}>
            <Database size={16} style={{ color: C.accent }} />
            Redis Monitor
          </h1>
          <p style={{ fontSize: "12px", color: C.txMuted, margin: "3px 0 0" }}>
            {info ? `Redis ${info.version} · ${info.role} · ${totalKeys.toLocaleString()} keys` : "Loading…"}
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          <button onClick={refresh}
            style={{ display: "flex", alignItems: "center", gap: "5px", padding: "7px 12px", background: C.card, border: `1px solid ${C.border}`, borderRadius: "6px", color: C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
            <RefreshCw size={12} /> Refresh
          </button>
          <button onClick={() => setFlushConfirm(true)}
            style={{ display: "flex", alignItems: "center", gap: "5px", padding: "7px 12px", background: "#EF44441a", border: `1px solid #EF444440`, borderRadius: "6px", color: C.critical, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>
            <Trash2 size={12} /> Flush DB
          </button>
        </div>
      </div>

      {/* Flush confirm */}
      {flushConfirm && (
        <div style={{ background: "#EF44441a", border: `1px solid #EF444440`, borderRadius: "8px", padding: "14px 16px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <AlertTriangle size={16} style={{ color: C.critical, flexShrink: 0 }} />
            <span style={{ fontSize: "12px", color: "#FCA5A5" }}>This will delete ALL keys from Redis. This action cannot be undone.</span>
          </div>
          <div style={{ display: "flex", gap: "8px", flexShrink: 0 }}>
            <button onClick={() => setFlushConfirm(false)} style={{ padding: "5px 12px", background: "transparent", border: `1px solid ${C.border}`, borderRadius: "5px", color: C.txMuted, fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>Cancel</button>
            <button onClick={flushAll} disabled={flushing} style={{ padding: "5px 12px", background: C.critical, border: "none", borderRadius: "5px", color: "#fff", fontSize: "11px", cursor: "pointer", fontFamily: "inherit", fontWeight: 700 }}>
              {flushing ? "Flushing…" : "Confirm Flush"}
            </button>
          </div>
        </div>
      )}

      {error && (
        <div style={{ background: "#EF44441a", border: "1px solid #EF444440", borderRadius: "6px", padding: "10px 14px", fontSize: "12px", color: C.critical }}>{error}</div>
      )}

      {/* Stats grid */}
      {info && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(150px, 1fr))", gap: "10px" }}>
          <StatCard label="Total Keys"       value={totalKeys.toLocaleString()} />
          <StatCard label="Memory Used"      value={info.used_memory_human} sub={`peak: ${info.used_memory_peak_human}`} />
          <StatCard label="Hit Rate"         value={`${info.hit_rate}%`} sub={`${info.keyspace_hits.toLocaleString()} hits`} color={info.hit_rate > 80 ? C.healthy : info.hit_rate > 50 ? C.medium : C.critical} />
          <StatCard label="Clients"          value={info.connected_clients} />
          <StatCard label="Ops/sec"          value={info.instantaneous_ops_per_sec} />
          <StatCard label="Uptime"           value={uptime(info.uptime_seconds)} />
          <StatCard label="Expired Keys"     value={info.expired_keys.toLocaleString()} />
          <StatCard label="Commands Total"   value={info.total_commands_processed.toLocaleString()} />
        </div>
      )}

      {/* Key browser */}
      <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: "8px" }}>
        {/* Filter bar */}
        <div style={{ padding: "12px 14px", borderBottom: `1px solid ${C.border}`, display: "flex", alignItems: "center", gap: "8px" }}>
          <span style={{ fontSize: "12px", fontWeight: 700, color: C.txPrimary, flexShrink: 0 }}>Key Browser</span>
          <span style={{ fontSize: "11px", color: C.txMuted, flexShrink: 0 }}>{totalKeys > 300 ? `showing 300 of ${totalKeys.toLocaleString()}` : `${keys.length} keys`}</span>
          <div style={{ flex: 1 }} />
          <div style={{ display: "flex", alignItems: "center", gap: "6px", background: C.secondary, border: `1px solid ${C.border}`, borderRadius: "5px", padding: "4px 8px" }}>
            <Search size={11} style={{ color: C.txMuted }} />
            <input
              value={input}
              onChange={e => setInput(e.target.value)}
              onKeyDown={e => e.key === "Enter" && applyPattern()}
              placeholder="Pattern e.g. mitre_enc:*"
              style={{ background: "transparent", border: "none", outline: "none", color: C.txPrimary, fontSize: "11px", width: "200px", fontFamily: "inherit" }}
            />
            {input !== "*" && <X size={11} style={{ color: C.txMuted, cursor: "pointer" }} onClick={() => { setInput("*"); setPattern("*"); fetchKeys("*"); }} />}
          </div>
          <button onClick={applyPattern} style={{ padding: "5px 10px", background: C.accent, border: "none", borderRadius: "5px", color: "#fff", fontSize: "11px", cursor: "pointer", fontFamily: "inherit" }}>Search</button>
        </div>

        {keysLoading ? (
          <div style={{ padding: "16px 14px", display: "flex", flexDirection: "column", gap: "6px" }}>
            {[1,2,3,4,5].map(i => <div key={i} style={{ height: "32px", borderRadius: "4px", background: C.secondary }} />)}
          </div>
        ) : keys.length === 0 ? (
          <div style={{ padding: "48px 24px", textAlign: "center", color: C.txMuted, fontSize: "12px" }}>
            No keys match pattern <code style={{ color: C.txSecondary }}>{pattern}</code>
          </div>
        ) : (
          <div>
            {keys.map(k => {
              const isOpen = expanded === k.key;
              const typeColor = TYPE_COLOR[k.type] ?? C.txMuted;
              const isDeleting = deleting === k.key;
              return (
                <div key={k.key} style={{ borderBottom: `1px solid ${C.border}` }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "10px", padding: "8px 14px", cursor: "pointer", transition: "background 0.1s" }}
                    onMouseEnter={e => { (e.currentTarget as HTMLDivElement).style.background = "#182438"; }}
                    onMouseLeave={e => { (e.currentTarget as HTMLDivElement).style.background = "transparent"; }}>
                    <div onClick={() => toggleExpand(k.key)} style={{ display: "flex", alignItems: "center", gap: "8px", flex: 1, minWidth: 0 }}>
                      {isOpen ? <ChevronDown size={12} style={{ color: C.txMuted, flexShrink: 0 }} /> : <ChevronRight size={12} style={{ color: C.txMuted, flexShrink: 0 }} />}
                      <span style={{ fontFamily: "monospace", fontSize: "12px", color: C.txPrimary, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{k.key}</span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexShrink: 0 }}>
                      <span style={{ fontSize: "10px", fontWeight: 700, padding: "2px 6px", borderRadius: "4px", background: `${typeColor}1a`, color: typeColor, border: `1px solid ${typeColor}30` }}>{k.type}</span>
                      <span style={{ fontFamily: "monospace", fontSize: "10px", color: C.txMuted, minWidth: "56px", textAlign: "right" }}>
                        {k.ttl === -1 ? "∞" : k.ttl === -2 ? "gone" : `TTL ${k.ttl}s`}
                      </span>
                      <span style={{ fontSize: "11px", color: C.txMuted, maxWidth: "200px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{k.preview}</span>
                      <button
                        onClick={e => { e.stopPropagation(); deleteKey(k.key); }}
                        disabled={isDeleting}
                        style={{ padding: "3px 7px", background: "transparent", border: `1px solid #EF444430`, borderRadius: "4px", color: "#EF4444", fontSize: "10px", cursor: "pointer", fontFamily: "inherit", opacity: isDeleting ? 0.5 : 1 }}>
                        {isDeleting ? "…" : <Trash2 size={11} />}
                      </button>
                    </div>
                  </div>
                  {isOpen && (
                    <div style={{ background: C.secondary, borderTop: `1px solid ${C.border}`, padding: "10px 14px 10px 36px" }}>
                      {kvLoading ? (
                        <div style={{ color: C.txMuted, fontSize: "11px" }}>Loading…</div>
                      ) : keyValue ? (
                        <pre style={{ margin: 0, fontSize: "11px", color: C.txSecondary, fontFamily: "monospace", whiteSpace: "pre-wrap", wordBreak: "break-all", maxHeight: "200px", overflowY: "auto" }}>
                          {JSON.stringify(keyValue.value, null, 2)}
                        </pre>
                      ) : (
                        <div style={{ color: C.txMuted, fontSize: "11px" }}>No value</div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
