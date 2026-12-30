"use client";

import { useEffect, useState, useCallback } from "react";
import { api } from "@/lib/api";

const C = {
  card:"#131D2D", secondary:"#182438", border:"#243247",
  critical:"#EF4444", high:"#F97316", medium:"#F59E0B", low:"#3B82F6",
  healthy:"#22C55E", accent:"#3B82F6",
  txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B",
};

interface AuditEntry {
  id: string;
  actor_email: string;
  actor_role: string;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  detail: string | null;
  created_at: string;
}

function actionColor(action: string): string {
  if (action.startsWith("user.")) return C.accent;
  if (action.startsWith("org.")) return C.medium;
  if (action.startsWith("wazuh_manager.")) return C.critical;
  return C.txMuted;
}

const RESOURCE_TYPES = ["", "user", "organization", "wazuh_manager"];

export default function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [page, setPage] = useState(0);
  const [actionFilter, setActionFilter] = useState("");
  const [resourceFilter, setResourceFilter] = useState("");
  const size = 50;

  const load = useCallback(async (pg: number, rt: string) => {
    setLoading(true);
    setError("");
    try {
      const params = new URLSearchParams({ page: String(pg), size: String(size) });
      if (rt) params.set("resource_type", rt);
      const data = await api.get<{ logs: AuditEntry[]; total: number }>(`/admin/audit-logs?${params}`);
      setLogs(data.logs);
      setTotal(data.total);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(page, resourceFilter); }, [page, resourceFilter, load]);

  const filtered = actionFilter
    ? logs.filter(l => l.action.toLowerCase().includes(actionFilter.toLowerCase()))
    : logs;

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:"14px" }}>
      <div>
        <h1 style={{ fontSize:"17px", fontWeight:800, color:C.txPrimary, margin:0 }}>Audit Logs</h1>
        <p style={{ fontSize:"12px", color:C.txMuted, margin:"3px 0 0" }}>
          Platform access logs and administrative action trail
        </p>
      </div>

      {/* Filter bar */}
      <div style={{ display:"flex", gap:"8px", alignItems:"center" }}>
        <input
          value={actionFilter}
          onChange={e => setActionFilter(e.target.value)}
          placeholder="Filter by action…"
          style={{
            flex:1, maxWidth:"280px", padding:"6px 10px",
            background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"6px",
            color:C.txPrimary, fontSize:"12px", outline:"none",
          }}
        />
        <select
          value={resourceFilter}
          onChange={e => { setResourceFilter(e.target.value); setPage(0); }}
          style={{
            padding:"6px 10px", background:C.secondary, border:`1px solid ${C.border}`,
            borderRadius:"6px", color:C.txPrimary, fontSize:"12px", outline:"none",
          }}
        >
          <option value="">All resource types</option>
          {RESOURCE_TYPES.filter(Boolean).map(rt => (
            <option key={rt} value={rt}>{rt}</option>
          ))}
        </select>
        <span style={{ fontSize:"11px", color:C.txMuted, marginLeft:"auto" }}>
          {total} total
        </span>
      </div>

      {/* Table */}
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
        {loading ? (
          <div style={{ padding:"48px", textAlign:"center", color:C.txMuted, fontSize:"12px" }}>
            Loading…
          </div>
        ) : error ? (
          <div style={{ padding:"48px", textAlign:"center", color:C.critical, fontSize:"12px" }}>
            {error}
          </div>
        ) : filtered.length === 0 ? (
          <div style={{ padding:"64px 24px", textAlign:"center", color:C.txMuted, fontSize:"12px" }}>
            No audit log entries yet — administrative actions will appear here
          </div>
        ) : (
          <table className="tbl" style={{ width:"100%", borderCollapse:"collapse", fontSize:"11px" }}>
            <thead>
              <tr style={{ borderBottom:`1px solid ${C.border}` }}>
                {["Timestamp","Actor","Action","Resource","Resource ID","Detail"].map(h => (
                  <th key={h} style={{ padding:"8px 12px", textAlign:"left", color:C.txMuted, fontWeight:600, whiteSpace:"nowrap" }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map(log => (
                <tr key={log.id} style={{ borderBottom:`1px solid ${C.border}` }}>
                  <td style={{ padding:"8px 12px", color:C.txMuted, whiteSpace:"nowrap" }}>
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                  <td style={{ padding:"8px 12px" }}>
                    <div style={{ color:C.txPrimary, fontWeight:500 }}>{log.actor_email}</div>
                    <div style={{ color:C.txMuted, fontSize:"10px", fontFamily:"monospace" }}>{log.actor_role}</div>
                  </td>
                  <td style={{ padding:"8px 12px" }}>
                    <span style={{
                      background:`${actionColor(log.action)}18`,
                      color:actionColor(log.action),
                      border:`1px solid ${actionColor(log.action)}30`,
                      borderRadius:"4px", padding:"2px 7px",
                      fontFamily:"monospace", fontSize:"10px", fontWeight:600,
                    }}>
                      {log.action}
                    </span>
                  </td>
                  <td style={{ padding:"8px 12px", color:C.txSecondary }}>{log.resource_type ?? "—"}</td>
                  <td style={{ padding:"8px 12px", color:C.txMuted, fontFamily:"monospace", fontSize:"10px" }}>
                    {log.resource_id ? log.resource_id.slice(0, 16) + "…" : "—"}
                  </td>
                  <td style={{ padding:"8px 12px", color:C.txMuted, maxWidth:"200px" }}>
                    <span title={log.detail ?? ""}>
                      {log.detail ? log.detail.slice(0, 60) + (log.detail.length > 60 ? "…" : "") : "—"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Pagination */}
      {total > size && (
        <div style={{ display:"flex", gap:"8px", alignItems:"center", justifyContent:"flex-end" }}>
          <button
            disabled={page === 0}
            onClick={() => setPage(p => p - 1)}
            style={{
              padding:"5px 12px", background:C.secondary, border:`1px solid ${C.border}`,
              borderRadius:"5px", color: page === 0 ? C.txMuted : C.txPrimary,
              fontSize:"11px", cursor: page === 0 ? "default" : "pointer",
            }}
          >
            Prev
          </button>
          <span style={{ fontSize:"11px", color:C.txMuted }}>
            Page {page + 1} of {Math.ceil(total / size)}
          </span>
          <button
            disabled={(page + 1) * size >= total}
            onClick={() => setPage(p => p + 1)}
            style={{
              padding:"5px 12px", background:C.secondary, border:`1px solid ${C.border}`,
              borderRadius:"5px", color: (page + 1) * size >= total ? C.txMuted : C.txPrimary,
              fontSize:"11px", cursor: (page + 1) * size >= total ? "default" : "pointer",
            }}
          >
            Next
          </button>
        </div>
      )}
    </div>
  );
}
