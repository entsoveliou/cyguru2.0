"use client";

import { useEffect, useState } from "react";
import { Cpu, ExternalLink, Copy, Check, RefreshCw, AlertTriangle, Terminal, Shield, Info } from "lucide-react";
import { api } from "@/lib/api";

const C = { card:"#131D2D",secondary:"#182438",border:"#243247",critical:"#EF4444",high:"#F97316",medium:"#F59E0B",low:"#3B82F6",healthy:"#22C55E",accent:"#3B82F6",txPrimary:"#E5E7EB",txSecondary:"#94A3B8",txMuted:"#64748B" };

interface AgentInfo {
  configured: boolean;
  manager_name?: string;
  enrollment_ip?: string;
  internal_ip?: string;
  enrollment_port?: number;
  events_port?: number;
  api_port?: number;
  wazuh_version?: string;
}

type OS = "deb" | "rpm" | "windows" | "macos";

function CopyBlock({ code, label }: { code: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    navigator.clipboard.writeText(code).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }
  return (
    <div style={{ position:"relative",marginTop:"6px" }}>
      {label && <div style={{ fontSize:"10px",color:C.txMuted,marginBottom:"4px",fontWeight:600 }}>{label}</div>}
      <div style={{ background:"#060C15",border:`1px solid ${C.border}`,borderRadius:"6px",padding:"10px 36px 10px 12px",fontFamily:"monospace",fontSize:"11px",color:"#86EFAC",whiteSpace:"pre-wrap",wordBreak:"break-all",lineHeight:1.7 }}>
        {code}
      </div>
      <button onClick={copy}
        style={{ position:"absolute",top:"8px",right:"8px",background:"transparent",border:`1px solid ${C.border}`,borderRadius:"4px",padding:"3px 6px",color:copied?C.healthy:C.txMuted,cursor:"pointer",display:"flex",alignItems:"center",gap:"3px",fontSize:"10px",transition:"all 0.15s",fontFamily:"inherit" }}>
        {copied ? <><Check size={10}/>Copied</> : <><Copy size={10}/>Copy</>}
      </button>
    </div>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <div style={{ display:"flex",gap:"12px" }}>
      <div style={{ width:"24px",height:"24px",borderRadius:"50%",background:`${C.accent}1a`,border:`1px solid ${C.accent}40`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0,marginTop:"1px" }}>
        <span style={{ fontSize:"10px",fontWeight:800,color:C.accent }}>{n}</span>
      </div>
      <div style={{ flex:1 }}>
        <div style={{ fontSize:"12px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>{title}</div>
        {children}
      </div>
    </div>
  );
}

function Tip({ children }: { children: React.ReactNode }) {
  return (
    <div style={{ display:"flex",gap:"8px",padding:"10px 12px",background:`${C.medium}0d`,border:`1px solid ${C.medium}30`,borderRadius:"6px" }}>
      <Info size={13} style={{ color:C.medium,flexShrink:0,marginTop:"1px" }}/>
      <span style={{ fontSize:"11px",color:C.txSecondary,lineHeight:1.6 }}>{children}</span>
    </div>
  );
}

export default function AgentManagementPage() {
  const [info, setInfo]     = useState<AgentInfo|null>(null);
  const [loading, setLoading] = useState(true);
  const [os, setOs]           = useState<OS>("deb");

  function load() {
    setLoading(true);
    api.get<AgentInfo>("/wazuh/agent-info")
      .then(d => { setInfo(d); setLoading(false); })
      .catch(() => { setInfo({ configured: false }); setLoading(false); });
  }
  useEffect(() => { load(); }, []);

  const mgr = info?.enrollment_ip ?? "<MANAGER_IP>";
  const ver = info?.wazuh_version ?? "4.9.0";
  const verDash = ver.replace(/\./g, "_");
  const ePort = info?.enrollment_port ?? 1515;

  const STEPS: Record<OS, { label: string; steps: React.ReactNode[] }> = {
    deb: {
      label: "Linux — Debian / Ubuntu",
      steps: [
        <Step key="1" n={1} title="Add Wazuh APT repository">
          <CopyBlock code={`curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH \\
  | gpg --no-default-keyring \\
      --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg \\
      --import && chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] \\
  https://packages.wazuh.com/4.x/apt/ stable main" \\
  | tee /etc/apt/sources.list.d/wazuh.list

apt-get update`}/>
        </Step>,
        <Step key="2" n={2} title="Install the agent (sets manager IP automatically)">
          <CopyBlock code={`WAZUH_MANAGER="${mgr}" apt-get install -y wazuh-agent`}/>
        </Step>,
        <Step key="3" n={3} title="Enable and start the service">
          <CopyBlock code={`systemctl daemon-reload
systemctl enable wazuh-agent
systemctl start wazuh-agent`}/>
        </Step>,
        <Step key="4" n={4} title="Verify enrollment">
          <CopyBlock code={`systemctl status wazuh-agent
# Should show: active (running)
# Then check on the Wazuh Dashboard → Agent Management`}/>
        </Step>,
      ],
    },
    rpm: {
      label: "Linux — RHEL / CentOS / Amazon Linux",
      steps: [
        <Step key="1" n={1} title="Add Wazuh YUM repository">
          <CopyBlock code={`rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH

cat > /etc/yum.repos.d/wazuh.repo << 'EOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
EOF`}/>
        </Step>,
        <Step key="2" n={2} title="Install the agent">
          <CopyBlock code={`WAZUH_MANAGER="${mgr}" yum install -y wazuh-agent`}/>
        </Step>,
        <Step key="3" n={3} title="Enable and start the service">
          <CopyBlock code={`systemctl daemon-reload
systemctl enable wazuh-agent
systemctl start wazuh-agent`}/>
        </Step>,
        <Step key="4" n={4} title="Verify enrollment">
          <CopyBlock code={`systemctl status wazuh-agent
/var/ossec/bin/agent_control -l`}/>
        </Step>,
      ],
    },
    windows: {
      label: "Windows",
      steps: [
        <Step key="1" n={1} title="Download the installer (PowerShell, run as Administrator)">
          <CopyBlock code={`Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-${ver}-1.msi" \`
  -OutFile "$env:TEMP\\wazuh-agent.msi"`}/>
        </Step>,
        <Step key="2" n={2} title="Install and configure manager IP">
          <CopyBlock code={`msiexec.exe /i "$env:TEMP\\wazuh-agent.msi" /q \`
  WAZUH_MANAGER="${mgr}" \`
  WAZUH_REGISTRATION_SERVER="${mgr}" \`
  WAZUH_REGISTRATION_PORT="${ePort}"`}/>
        </Step>,
        <Step key="3" n={3} title="Start the Wazuh service">
          <CopyBlock code={`NET START WazuhSvc`}/>
        </Step>,
        <Step key="4" n={4} title="Verify (check Services or Event Log)">
          <CopyBlock code={`Get-Service WazuhSvc
# Status should be: Running`}/>
        </Step>,
      ],
    },
    macos: {
      label: "macOS",
      steps: [
        <Step key="1" n={1} title="Download the package">
          <CopyBlock code={`# Intel:
curl -so wazuh-agent.pkg https://packages.wazuh.com/4.x/macos/wazuh-agent-${ver}-1.intel64.pkg

# Apple Silicon (M1/M2/M3):
curl -so wazuh-agent.pkg https://packages.wazuh.com/4.x/macos/wazuh-agent-${ver}-1.arm64.pkg`}/>
        </Step>,
        <Step key="2" n={2} title="Set manager IP and install">
          <CopyBlock code={`echo "WAZUH_MANAGER='${mgr}'" > /tmp/wazuh_envs
sudo installer -pkg wazuh-agent.pkg -target / -applyChoiceChangesXML /tmp/wazuh_envs`}/>
          <div style={{ marginTop:"6px",fontSize:"11px",color:C.txMuted }}>Or manually set the manager after install:</div>
          <CopyBlock code={`sudo sed -i '' "s|MANAGER_IP|${mgr}|g" /Library/Ossec/etc/ossec.conf`}/>
        </Step>,
        <Step key="3" n={3} title="Start the agent">
          <CopyBlock code={`sudo /Library/Ossec/bin/wazuh-control start`}/>
        </Step>,
        <Step key="4" n={4} title="Verify enrollment">
          <CopyBlock code={`sudo /Library/Ossec/bin/agent_control -l`}/>
        </Step>,
      ],
    },
  };

  const current = STEPS[os];

  const OS_TABS: { key: OS; label: string }[] = [
    { key:"deb",     label:"Debian / Ubuntu" },
    { key:"rpm",     label:"RHEL / CentOS" },
    { key:"windows", label:"Windows" },
    { key:"macos",   label:"macOS" },
  ];

  return (
    <div style={{ padding:"20px 24px",display:"flex",flexDirection:"column",gap:"16px" }}>
      {/* Header */}
      <div style={{ display:"flex",justifyContent:"space-between",alignItems:"flex-start",flexWrap:"wrap",gap:"10px" }}>
        <div>
          <h1 style={{ fontSize:"17px",fontWeight:800,color:C.txPrimary,margin:0 }}>Agent Management</h1>
          <p style={{ fontSize:"12px",color:C.txMuted,margin:"3px 0 0" }}>Install and enroll Wazuh agents on your endpoints</p>
        </div>
        <button onClick={load} style={{ display:"flex",alignItems:"center",gap:"5px",padding:"7px 12px",background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",color:C.txMuted,fontSize:"11px",cursor:"pointer",fontFamily:"inherit" }}>
          <RefreshCw size={12}/> Refresh
        </button>
      </div>

      {/* Manager status card */}
      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px",padding:"16px",display:"flex",alignItems:"center",justifyContent:"space-between",flexWrap:"wrap",gap:"12px" }}>
        <div style={{ display:"flex",alignItems:"center",gap:"12px" }}>
          <div style={{ width:"38px",height:"38px",borderRadius:"8px",background:info?.configured?`${C.healthy}18`:`${C.medium}18`,display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0 }}>
            <Shield size={18} style={{ color:info?.configured?C.healthy:C.medium }}/>
          </div>
          <div>
            {loading ? (
              <div style={{ height:"16px",width:"180px",background:"#182438",borderRadius:"4px",animation:"pulse-dot 1.5s ease-in-out infinite" }}/>
            ) : info?.configured ? (
              <>
                <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>{info.manager_name}</div>
                <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"2px",fontFamily:"monospace" }}>
                  Enrollment: <span style={{ color:C.accent }}>{info.enrollment_ip}:{info.enrollment_port}</span>
                  <span style={{ margin:"0 8px",color:C.border }}>·</span>
                  Events: <span style={{ color:C.accent }}>{info.enrollment_ip}:{info.events_port}</span>
                </div>
              </>
            ) : (
              <div>
                <div style={{ fontSize:"13px",fontWeight:700,color:C.medium }}>No Manager Configured</div>
                <div style={{ fontSize:"11px",color:C.txMuted,marginTop:"2px" }}>Add a Wazuh manager in Organizations first</div>
              </div>
            )}
          </div>
        </div>

        {/* Wazuh Dashboard link */}
        {info?.configured && (
          <a href={`https://${info.enrollment_ip ?? 'localhost'}:5601`} target="_blank" rel="noreferrer"
            style={{ display:"flex",alignItems:"center",gap:"6px",padding:"8px 14px",background:C.accent,borderRadius:"6px",color:"#fff",fontSize:"11px",fontWeight:600,textDecoration:"none",flexShrink:0 }}>
            <ExternalLink size={12}/> Open Wazuh Dashboard
          </a>
        )}
      </div>

      {/* Quick info row */}
      {info?.configured && (
        <div style={{ display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"10px" }}>
          {[
            { label:"Manager IP",        value:info.enrollment_ip!,          mono:true },
            { label:"Enrollment Port",   value:String(info.enrollment_port!), mono:true },
            { label:"Events Port",       value:String(info.events_port!),     mono:true },
            { label:"Wazuh Version",     value:info.wazuh_version!,           mono:true },
          ].map(r => (
            <div key={r.label} style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"6px",padding:"10px 12px" }}>
              <div style={{ fontSize:"10px",color:C.txMuted,marginBottom:"4px" }}>{r.label}</div>
              <div style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary,fontFamily:r.mono?"monospace":"inherit" }}>{r.value}</div>
            </div>
          ))}
        </div>
      )}

      {/* Installation guide */}
      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        <div style={{ padding:"12px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",alignItems:"center",gap:"8px" }}>
          <Terminal size={14} style={{ color:C.accent }}/>
          <span style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>Installation Guide</span>
        </div>

        {/* OS Tabs */}
        <div style={{ display:"flex",borderBottom:`1px solid ${C.border}` }}>
          {OS_TABS.map(t => (
            <button key={t.key} onClick={()=>setOs(t.key)}
              style={{ padding:"10px 16px",background:"transparent",border:"none",borderBottom:`2px solid ${os===t.key?C.accent:"transparent"}`,color:os===t.key?C.txPrimary:C.txMuted,fontSize:"11px",fontWeight:os===t.key?700:400,cursor:"pointer",fontFamily:"inherit",transition:"all 0.1s" }}>
              {t.label}
            </button>
          ))}
        </div>

        {/* Steps */}
        <div style={{ padding:"20px",display:"flex",flexDirection:"column",gap:"20px" }}>
          {info?.configured && !/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(info.enrollment_ip ?? "") && (
            <div style={{ display:"flex",gap:"8px",padding:"10px 12px",background:`${C.medium}0d`,border:`1px solid ${C.medium}30`,borderRadius:"6px" }}>
              <AlertTriangle size={13} style={{ color:C.medium,flexShrink:0,marginTop:"1px" }}/>
              <span style={{ fontSize:"11px",color:C.txSecondary,lineHeight:1.6 }}>
                Your manager&apos;s enrollment IP is <code style={{ background:"#060C15",padding:"1px 4px",borderRadius:"3px",color:C.accent }}>{info.enrollment_ip}</code> — this is a Docker hostname, not reachable from outside Docker.
                Set the <strong>External IP</strong> field when editing the manager in <a href="/organizations" style={{ color:C.accent }}>Organizations</a>, or replace <code style={{ background:"#060C15",padding:"1px 4px",borderRadius:"3px",color:C.accent }}>{info.enrollment_ip}</code> in the commands below with your host&apos;s real IP address.
              </span>
            </div>
          )}

          {!info?.configured && (
            <div style={{ display:"flex",gap:"8px",padding:"10px 12px",background:`${C.high}0d`,border:`1px solid ${C.high}30`,borderRadius:"6px" }}>
              <AlertTriangle size={13} style={{ color:C.high,flexShrink:0,marginTop:"1px" }}/>
              <span style={{ fontSize:"11px",color:C.txSecondary,lineHeight:1.6 }}>
                Manager IP shown as <code style={{ background:"#060C15",padding:"1px 4px",borderRadius:"3px",color:C.accent }}>&lt;MANAGER_IP&gt;</code> — configure a Wazuh manager under Organizations to get the real IP.
              </span>
            </div>
          )}

          {current.steps}
        </div>
      </div>

      {/* After enrollment */}
      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        <div style={{ padding:"12px 16px",borderBottom:`1px solid ${C.border}`,display:"flex",alignItems:"center",gap:"8px" }}>
          <Cpu size={14} style={{ color:C.accent }}/>
          <span style={{ fontSize:"13px",fontWeight:700,color:C.txPrimary }}>After Enrollment</span>
        </div>
        <div style={{ padding:"16px 20px",display:"flex",flexDirection:"column",gap:"12px" }}>
          <div style={{ fontSize:"12px",color:C.txMuted,lineHeight:1.7 }}>
            Once the agent enrolls it will appear in <strong style={{ color:C.txPrimary }}>Endpoints</strong> after you click <strong style={{ color:C.txPrimary }}>Sync with Wazuh</strong>. Alerts start flowing into <strong style={{ color:C.txPrimary }}>Security Events</strong> immediately.
          </div>

          <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"10px" }}>
            <div style={{ background:C.secondary,borderRadius:"6px",padding:"12px" }}>
              <div style={{ fontSize:"11px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>Sync agents</div>
              <div style={{ fontSize:"11px",color:C.txMuted,lineHeight:1.6 }}>
                Go to <strong style={{ color:C.txSecondary }}>Endpoints → Sync with Wazuh</strong> to pull the enrolled agent into Cyguru&apos;s database.
              </div>
            </div>
            <div style={{ background:C.secondary,borderRadius:"6px",padding:"12px" }}>
              <div style={{ fontSize:"11px",fontWeight:700,color:C.txPrimary,marginBottom:"6px" }}>Assign to organization</div>
              <div style={{ fontSize:"11px",color:C.txMuted,lineHeight:1.6 }}>
                Agents are automatically scoped to the organization that owns the manager they enrolled against.
              </div>
            </div>
          </div>

          <div style={{ display:"flex",flexDirection:"column",gap:"8px" }}>
            <div style={{ fontSize:"11px",fontWeight:700,color:C.txPrimary }}>Enable additional Wazuh modules (recommended)</div>
            {[
              { label:"Vulnerability Detection", cmd:"Add <wodle name=\"syscollector\"> ... </wodle> to ossec.conf" },
              { label:"File Integrity Monitoring", cmd:"Already enabled by default — monitors /etc, /bin, /sbin on Linux" },
              { label:"Security Configuration Assessment (SCA)", cmd:"Already enabled by default — runs CIS benchmark checks" },
              { label:"Rootkit Detection", cmd:"Already enabled by default — rootcheck module runs periodically" },
            ].map(m => (
              <div key={m.label} style={{ display:"flex",gap:"8px",alignItems:"flex-start" }}>
                <div style={{ width:"5px",height:"5px",borderRadius:"50%",background:C.healthy,flexShrink:0,marginTop:"5px" }}/>
                <div>
                  <span style={{ fontSize:"11px",fontWeight:600,color:C.txPrimary }}>{m.label}</span>
                  <span style={{ fontSize:"10px",color:C.txMuted,display:"block",marginTop:"1px" }}>{m.cmd}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Tips */}
      <div style={{ background:C.card,border:`1px solid ${C.border}`,borderRadius:"8px" }}>
        <div style={{ padding:"12px 16px",borderBottom:`1px solid ${C.border}`,fontSize:"13px",fontWeight:700,color:C.txPrimary }}>Tips &amp; Troubleshooting</div>
        <div style={{ padding:"16px 20px",display:"flex",flexDirection:"column",gap:"8px" }}>
          <Tip>The manager&apos;s enrollment port <strong>1515</strong> must be reachable from the agent. If behind a firewall, open TCP 1515 (enrollment) and TCP 1514 (events) inbound on the manager host.</Tip>
          <Tip>If the agent enrolls but shows <strong>Never Connected</strong> in Endpoints, check that port 1514 is open and the agent service is running. The ossec.log file at <code style={{ background:"#060C15",padding:"1px 4px",borderRadius:"3px",color:C.accent }}>/var/ossec/logs/ossec.log</code> has details.</Tip>
          <Tip>Agents appear in Wazuh Dashboard under <strong>Agents → Manage Agents</strong> immediately after enrollment, before you sync to Cyguru.</Tip>
          <Tip>To name an agent, set the <code style={{ background:"#060C15",padding:"1px 4px",borderRadius:"3px",color:C.accent }}>WAZUH_AGENT_NAME</code> environment variable during install, e.g. <code style={{ background:"#060C15",padding:"1px 4px",borderRadius:"3px",color:C.accent }}>WAZUH_MANAGER=&quot;…&quot; WAZUH_AGENT_NAME=&quot;web-prod-01&quot; apt-get install wazuh-agent</code></Tip>
          <Tip>For Docker containers, use the host&apos;s external IP as the manager address — Docker&apos;s internal hostname is not reachable from outside the Docker network.</Tip>
          <Tip>Vulnerability detection data appears in the Vulnerabilities page only after the first full scan completes (~15 min after agent start, then every 5 hours).</Tip>
        </div>
      </div>
    </div>
  );
}
