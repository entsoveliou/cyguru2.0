"use client";

import { useEffect, useState, useCallback } from "react";
import { RefreshCw } from "lucide-react";
import { api } from "@/lib/api";

const C = {
  card:"#131D2D", secondary:"#182438", border:"#243247",
  critical:"#EF4444", healthy:"#22C55E", accent:"#3B82F6",
  txPrimary:"#E5E7EB", txSecondary:"#94A3B8", txMuted:"#64748B",
};

interface Agent { id: string; name: string; status?: string; }

type Tab = "hardware" | "packages" | "ports";

export default function AssetsPage() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [agentId, setAgentId] = useState("000");
  const [tab, setTab] = useState<Tab>("hardware");
  const [hardware, setHardware] = useState<Record<string, unknown> | null>(null);
  const [packages, setPackages] = useState<unknown[]>([]);
  const [pkgTotal, setPkgTotal] = useState(0);
  const [pkgSearch, setPkgSearch] = useState("");
  const [pkgPage, setPkgPage] = useState(0);
  const [ports, setPorts] = useState<unknown[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [rev, setRev] = useState(0);

  useEffect(() => {
    api.get<{ agents: Agent[] }>("/wazuh/agents/live")
      .then(data => {
        const list = (data.agents ?? []).filter(a => a.id !== "000");
        setAgents(list);
        if (list.length > 0) setAgentId(list[0].id);
      })
      .catch(() => {});
  }, []);

  const loadHardware = useCallback(async (aid: string) => {
    setLoading(true); setError("");
    try {
      const data = await api.get<Record<string, unknown>>(`/wazuh/syscollector/${aid}/hardware`);
      setHardware(data);
    } catch { setHardware(null); setError("Failed to load hardware info"); }
    finally { setLoading(false); }
  }, []);

  const loadPackages = useCallback(async (aid: string, pg: number, search: string) => {
    setLoading(true); setError("");
    try {
      const params = new URLSearchParams({ page: String(pg), size:"50" });
      if (search) params.set("search", search);
      const data = await api.get<{ packages: unknown[]; total: number }>(`/wazuh/syscollector/${aid}/packages?${params}`);
      setPackages(data.packages ?? []);
      setPkgTotal(data.total ?? 0);
    } catch { setError("Failed to load packages"); }
    finally { setLoading(false); }
  }, []);

  const loadPorts = useCallback(async (aid: string) => {
    setLoading(true); setError("");
    try {
      const data = await api.get<{ ports: unknown[] }>(`/wazuh/syscollector/${aid}/ports`);
      setPorts(data.ports ?? []);
    } catch { setError("Failed to load ports"); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    if (tab === "hardware") loadHardware(agentId);
    else if (tab === "packages") loadPackages(agentId, pkgPage, pkgSearch);
    else if (tab === "ports") loadPorts(agentId);
  }, [tab, agentId, pkgPage, rev, loadHardware, loadPackages, loadPorts]);

  const hw = hardware as Record<string, unknown> | null;

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:"14px" }}>
      <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start" }}>
        <div>
          <h1 style={{ fontSize:"17px", fontWeight:800, color:C.txPrimary, margin:0 }}>Assets</h1>
          <p style={{ fontSize:"12px", color:C.txMuted, margin:"3px 0 0" }}>
            Hardware and software inventory across monitored endpoints
          </p>
        </div>
        <button
          onClick={() => setRev(r => r + 1)}
          style={{ display:"flex", alignItems:"center", gap:"6px", padding:"6px 12px", background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"6px", color:C.txPrimary, fontSize:"11px", cursor:"pointer" }}
        >
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      {/* Agent selector */}
      <div style={{ display:"flex", alignItems:"center", gap:"10px" }}>
        <label style={{ fontSize:"11px", color:C.txMuted }}>Agent:</label>
        <select
          value={agentId}
          onChange={e => { setAgentId(e.target.value); setPkgPage(0); }}
          style={{ padding:"6px 10px", background:C.secondary, border:`1px solid ${C.border}`, borderRadius:"6px", color:C.txPrimary, fontSize:"12px", outline:"none" }}
        >
          <option value="000">000 — Manager</option>
          {agents.map(a => (
            <option key={a.id} value={a.id}>
              {a.id} — {a.name}
            </option>
          ))}
        </select>
      </div>

      {/* Tabs */}
      <div style={{ display:"flex", gap:"2px", borderBottom:`1px solid ${C.border}` }}>
        {(["hardware","packages","ports"] as Tab[]).map(t => (
          <button
            key={t}
            onClick={() => { setTab(t); setPkgPage(0); }}
            style={{
              padding:"7px 16px", fontSize:"12px", fontWeight:600,
              background:"transparent", border:"none",
              borderBottom: tab === t ? `2px solid ${C.accent}` : "2px solid transparent",
              color: tab === t ? C.accent : C.txMuted,
              cursor:"pointer", textTransform:"capitalize",
            }}
          >
            {t}
          </button>
        ))}
      </div>

      {error && (
        <div style={{ background:`${C.critical}18`, border:`1px solid ${C.critical}30`, borderRadius:"6px", padding:"10px 14px", fontSize:"12px", color:C.critical }}>{error}</div>
      )}

      {loading ? (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"48px", textAlign:"center", color:C.txMuted, fontSize:"12px" }}>Loading…</div>
      ) : tab === "hardware" ? (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", padding:"16px" }}>
          {!hw || Object.keys(hw).length === 0 ? (
            <div style={{ textAlign:"center", color:C.txMuted, fontSize:"12px", padding:"24px" }}>No hardware data for this agent.</div>
          ) : (
            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(200px,1fr))", gap:"12px" }}>
              {[
                ["CPU", (hw.cpu as Record<string,unknown>)?.name as string],
                ["CPU Cores", String((hw.cpu as Record<string,unknown>)?.cores ?? "—")],
                ["RAM Total", hw.ram ? `${Math.round(Number((hw.ram as Record<string,unknown>).total ?? 0)/1024)} MB` : "—"],
                ["RAM Free", hw.ram ? `${Math.round(Number((hw.ram as Record<string,unknown>).free ?? 0)/1024)} MB` : "—"],
                ["Board Serial", (hw.board_serial as string) ?? "—"],
                ["Scan Time", (hw.scan as Record<string,unknown>)?.time as string ?? "—"],
              ].map(([label, val]) => (
                <div key={label as string} style={{ background:"#182438", border:`1px solid ${C.border}`, borderRadius:"6px", padding:"10px 12px" }}>
                  <div style={{ fontSize:"10px", color:C.txMuted, marginBottom:"4px" }}>{label as string}</div>
                  <div style={{ fontSize:"12px", color:C.txPrimary, fontWeight:600, wordBreak:"break-all" }}>{val ?? "—"}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : tab === "packages" ? (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
          <div style={{ padding:"10px 12px", borderBottom:`1px solid ${C.border}`, display:"flex", gap:"8px" }}>
            <input
              value={pkgSearch}
              onChange={e => { setPkgSearch(e.target.value); setPkgPage(0); }}
              onKeyDown={e => { if (e.key === "Enter") loadPackages(agentId, 0, pkgSearch); }}
              placeholder="Search packages…"
              style={{ flex:1, padding:"5px 10px", background:"#182438", border:`1px solid ${C.border}`, borderRadius:"5px", color:C.txPrimary, fontSize:"11px", outline:"none" }}
            />
            <button onClick={() => loadPackages(agentId, 0, pkgSearch)} style={{ padding:"5px 12px", background:C.accent, border:"none", borderRadius:"5px", color:"#fff", fontSize:"11px", cursor:"pointer" }}>Search</button>
            <span style={{ fontSize:"11px", color:C.txMuted, alignSelf:"center" }}>{pkgTotal} packages</span>
          </div>
          {packages.length === 0 ? (
            <div style={{ padding:"32px", textAlign:"center", color:C.txMuted, fontSize:"12px" }}>No packages found.</div>
          ) : (
            <table className="tbl" style={{ width:"100%", borderCollapse:"collapse", fontSize:"11px" }}>
              <thead>
                <tr style={{ borderBottom:`1px solid ${C.border}` }}>
                  {["Name","Version","Architecture","Vendor","Format"].map(h => (
                    <th key={h} style={{ padding:"7px 12px", textAlign:"left", color:C.txMuted, fontWeight:600 }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {(packages as Array<Record<string,string>>).map((pkg, i) => (
                  <tr key={i} style={{ borderBottom:`1px solid ${C.border}` }}>
                    <td style={{ padding:"7px 12px", color:C.txPrimary, fontWeight:500 }}>{pkg.name ?? "—"}</td>
                    <td style={{ padding:"7px 12px", color:C.txSecondary }}>{pkg.version ?? "—"}</td>
                    <td style={{ padding:"7px 12px", color:C.txMuted }}>{pkg.architecture ?? "—"}</td>
                    <td style={{ padding:"7px 12px", color:C.txMuted }}>{pkg.vendor ?? "—"}</td>
                    <td style={{ padding:"7px 12px", color:C.txMuted, fontFamily:"monospace", fontSize:"10px" }}>{pkg.format ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {pkgTotal > 50 && (
            <div style={{ padding:"10px 12px", borderTop:`1px solid ${C.border}`, display:"flex", gap:"8px", justifyContent:"flex-end" }}>
              <button disabled={pkgPage === 0} onClick={() => setPkgPage(p => p-1)} style={{ padding:"4px 10px", background:"#182438", border:`1px solid ${C.border}`, borderRadius:"4px", color: pkgPage===0 ? C.txMuted : C.txPrimary, fontSize:"11px", cursor: pkgPage===0?"default":"pointer" }}>Prev</button>
              <span style={{ fontSize:"11px", color:C.txMuted, alignSelf:"center" }}>Page {pkgPage+1}</span>
              <button disabled={(pkgPage+1)*50>=pkgTotal} onClick={() => setPkgPage(p => p+1)} style={{ padding:"4px 10px", background:"#182438", border:`1px solid ${C.border}`, borderRadius:"4px", color:(pkgPage+1)*50>=pkgTotal?C.txMuted:C.txPrimary, fontSize:"11px", cursor:(pkgPage+1)*50>=pkgTotal?"default":"pointer" }}>Next</button>
            </div>
          )}
        </div>
      ) : (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:"8px", overflow:"hidden" }}>
          {ports.length === 0 ? (
            <div style={{ padding:"32px", textAlign:"center", color:C.txMuted, fontSize:"12px" }}>No open ports found.</div>
          ) : (
            <table className="tbl" style={{ width:"100%", borderCollapse:"collapse", fontSize:"11px" }}>
              <thead>
                <tr style={{ borderBottom:`1px solid ${C.border}` }}>
                  {["Port","Local IP","Protocol","State","Process"].map(h => (
                    <th key={h} style={{ padding:"7px 12px", textAlign:"left", color:C.txMuted, fontWeight:600 }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {(ports as Array<Record<string,unknown>>).map((p, i) => {
                  const local = p.local as Record<string,unknown> ?? {};
                  const proc = p.process as Record<string,unknown> ?? {};
                  return (
                    <tr key={i} style={{ borderBottom:`1px solid ${C.border}` }}>
                      <td style={{ padding:"7px 12px", color:C.accent, fontFamily:"monospace", fontWeight:600 }}>{String(local.port ?? "—")}</td>
                      <td style={{ padding:"7px 12px", color:C.txSecondary }}>{String(local.ip ?? "—")}</td>
                      <td style={{ padding:"7px 12px", color:C.txMuted, fontFamily:"monospace", fontSize:"10px" }}>{String(p.protocol ?? "—")}</td>
                      <td style={{ padding:"7px 12px" }}>
                        <span style={{ color: String(p.state) === "listening" ? C.healthy : C.txMuted, fontWeight:600, fontSize:"10px" }}>
                          {String(p.state ?? "—")}
                        </span>
                      </td>
                      <td style={{ padding:"7px 12px", color:C.txMuted }}>{String(proc.name ?? "—")}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}
