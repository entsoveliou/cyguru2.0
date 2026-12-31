"""
Seeds InvestigationTemplate rows into the knowledge DB.

Each template defines standard L1 SOC thinking for a Wazuh rule group:
  - What questions the analyst (AI or human) must answer
  - What indicates a real threat vs. a false positive
  - Which tools to call and what to look for
  - When to escalate to L2

These templates are injected directly into the agentic LLM system prompt,
giving the AI structured, consistent reasoning for each alert class.
"""
import json
import logging
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.knowledge_models import InvestigationTemplate

logger = logging.getLogger(__name__)

TEMPLATES = [
    {
        "rule_group": "authentication",
        "display_name": "Authentication Failures",
        "threat_description": (
            "Failed authentication attempts — SSH, RDP, SMB, web logins, Kerberos. "
            "Covers brute force, credential stuffing, password spraying, and account enumeration."
        ),
        "kill_chain_phase": "credential_access",
        "investigation_questions": [
            "How many failed attempts occurred? What is the rate (attempts per minute)?",
            "Is the source IP internal or external? Have you seen it before on this or other agents?",
            "Which accounts were targeted? Are any of them privileged (root, admin, service accounts)?",
            "Was any authentication attempt successful? Check for a type-3 logon or SSH accepted event immediately after.",
            "Is this pattern consistent with a single human (sequential usernames) or automated (parallel, random usernames)?",
        ],
        "threat_indicators": [
            "Source IP is external (not RFC-1918)",
            "More than 20 failed attempts in a 5-minute window",
            "Targeting privileged accounts: root, admin, administrator, service accounts",
            "A successful authentication follows the failures",
            "Same source IP seen across multiple agents (password spray)",
            "Attempts targeting many different usernames (enumeration)",
        ],
        "benign_indicators": [
            "Source IP is a known internal system (jump host, monitoring system, backup agent)",
            "Single or very few attempts followed by no further activity",
            "User is known to mistype their own password frequently (previous incidents)",
            "Active maintenance or deployment window",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["brute_force", "credential_stuffing", "password_spray", "account_enumeration"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) a successful login follows failures, "
            "(2) the same source is targeting multiple hosts, "
            "(3) a Domain Admin or service account is targeted."
        ),
    },
    {
        "rule_group": "malware",
        "display_name": "Malware Detection",
        "threat_description": (
            "Malware, ransomware, trojans, worms, rootkits, and other malicious software detected "
            "by Wazuh FIM, AV integration, or behavioral rules."
        ),
        "kill_chain_phase": "execution",
        "investigation_questions": [
            "What is the malware family or signature name? What category (ransomware, RAT, loader)?",
            "What is the file path and name? Is it in a system directory, temp folder, or user profile?",
            "Was the file quarantined/blocked, or is it still active on the filesystem?",
            "What process dropped or executed the malicious file — check the parent process chain.",
            "Are there any outbound network connections from this host to external IPs after detection?",
            "Are there any persistence mechanisms (new services, scheduled tasks, registry run keys, .bashrc changes)?",
        ],
        "threat_indicators": [
            "Malware is active/unquarantined on the filesystem",
            "Process chain shows the file was spawned by Office, browser, or a LOLBin",
            "Outbound connections to new external IPs after the detection timestamp",
            "File dropped in %TEMP%, %APPDATA%, or /tmp",
            "File hash matches known ransomware, RAT, or commodity malware family",
            "New service, scheduled task, or registry run key created after infection",
        ],
        "benign_indicators": [
            "File was quarantined immediately and no further execution occurred",
            "Known security testing file (EICAR test, authorized pentest artifact)",
            "Isolated lab or sandbox environment with no production data",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["ransomware", "rat", "trojan", "loader", "worm", "rootkit", "infostealer"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) file is active/unquarantined, "
            "(2) there are outbound connections, "
            "(3) persistence was established, "
            "(4) this is a server or domain controller."
        ),
    },
    {
        "rule_group": "syscheck",
        "display_name": "File Integrity Monitoring (FIM)",
        "threat_description": (
            "Unauthorized or unexpected changes to monitored files and directories — "
            "system binaries, configuration files, cron jobs, SSH authorized_keys, /etc/passwd."
        ),
        "kill_chain_phase": "defense_evasion",
        "investigation_questions": [
            "What file was changed? Is it a system binary, config file, or user file?",
            "What specifically changed — content, permissions, ownership, or hash?",
            "What process or user made the change? Was it a package manager or manual edit?",
            "Was there a known software update, patch window, or deployment happening at this time?",
            "Are there other FIM changes on this host in the same time window?",
            "For Linux: was /etc/passwd, /etc/sudoers, /etc/cron*, or ~/.bashrc modified?",
            "For Windows: were any files in System32 or program directories modified outside a patch window?",
        ],
        "threat_indicators": [
            "System binary (e.g. /bin/bash, /usr/bin/sudo, C:\\Windows\\System32\\*) was modified",
            "Change outside a known maintenance window",
            "/etc/passwd, /etc/shadow, /etc/sudoers, or ~/.ssh/authorized_keys modified",
            "File permissions changed to world-writable on a sensitive path",
            "Multiple files changed simultaneously suggesting scripted modification",
            "Modification by an unexpected user (not root, not package manager)",
        ],
        "benign_indicators": [
            "Change matches a known package manager update (apt, yum, pip, etc.)",
            "Change occurred during scheduled maintenance window",
            "File is a log or temp file that rotates regularly",
            "Change made by a known deployment automation account",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["file_tampering", "backdoor_install", "privilege_persistence", "config_modification"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) system binary was modified, "
            "(2) SSH authorized_keys or sudoers was changed, "
            "(3) this is a server or domain controller."
        ),
    },
    {
        "rule_group": "rootcheck",
        "display_name": "Rootkit / Rootcheck Detection",
        "threat_description": (
            "Rootkit indicators, hidden processes, hidden ports, and kernel-level tampering "
            "detected by Wazuh rootcheck scans."
        ),
        "kill_chain_phase": "persistence",
        "investigation_questions": [
            "What specific rootkit indicator was found — hidden process, hidden port, modified kernel module?",
            "Are there any hidden processes that do not appear in /proc or the process list?",
            "Are there ports open at the kernel level that are not visible in netstat?",
            "Are there any kernel modules loaded that are not in the standard module list?",
            "Is this a known false positive for this specific OS/kernel version?",
            "What other alerts are present on this host around the same time?",
        ],
        "threat_indicators": [
            "Hidden processes detected that are not in the normal process list",
            "Hidden network ports — service listening but not visible in netstat",
            "Modified or unsigned kernel modules",
            "Concurrent FIM alerts on system binaries",
            "Concurrent authentication or privilege escalation alerts",
        ],
        "benign_indicators": [
            "Known false positive for the specific kernel/OS version",
            "Single low-level finding with no corroborating evidence",
            "System was recently patched and rootcheck ran immediately after",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["rootkit", "kernel_implant", "process_hiding"],
        "escalation_criteria": (
            "Escalate to L2 immediately if any rootkit indicator is confirmed — "
            "rootkits imply deep persistence and require forensic investigation."
        ),
    },
    {
        "rule_group": "sudo",
        "display_name": "Privilege Escalation (sudo)",
        "threat_description": (
            "Use of sudo or su to escalate privileges on Linux/Unix systems. "
            "Covers authorized and unauthorized privilege use, sudo policy violations."
        ),
        "kill_chain_phase": "privilege_escalation",
        "investigation_questions": [
            "Who ran the sudo command and from which terminal/session?",
            "What command did they execute with elevated privileges?",
            "Does this user normally use sudo? Check their history from get_agent_history.",
            "What did they do AFTER escalating — look for file access, network connections, or new processes.",
            "Was this during working hours, and is it a sanctioned administrative task?",
            "Was this run from an interactive terminal or a non-interactive/scripted session?",
        ],
        "threat_indicators": [
            "User does not normally use sudo (first occurrence in history)",
            "Command is a shell spawn: sudo bash, sudo su, sudo -i",
            "Executed from a non-interactive session (cron, service, reverse shell)",
            "Followed by sensitive file access (/etc/passwd, /etc/shadow, SSH keys)",
            "Followed by outbound network connection",
            "Sudo violation or attempted unauthorized escalation (pam_unix)",
        ],
        "benign_indicators": [
            "Known system administrator performing routine maintenance",
            "Package management operation (sudo apt, sudo yum, sudo pip)",
            "Known deployment automation account",
            "Single occurrence with no follow-on activity",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["privilege_escalation", "lateral_movement", "unauthorized_access"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) escalation was performed by an unexpected user, "
            "(2) escalation led to sensitive data access or outbound connection, "
            "(3) this is a production server or domain controller."
        ),
    },
    {
        "rule_group": "win_malware",
        "display_name": "Windows Malware / Defender Events",
        "threat_description": (
            "Windows Defender, antivirus, and behavioral detection events on Windows endpoints. "
            "Covers detections, blocks, quarantine failures, and AV component disabling."
        ),
        "kill_chain_phase": "execution",
        "investigation_questions": [
            "What was detected? What malware family (Trojan, Ransomware, Backdoor, Miner)?",
            "What is the detection state — blocked, quarantined, allowed, or active?",
            "What process dropped or executed the file — check the parent process chain.",
            "Were any Windows Defender components disabled before or after this detection?",
            "Are there Sysmon process creation events on this host in the same window?",
            "Any unusual network connections from this host after the detection time?",
        ],
        "threat_indicators": [
            "Detection state is 'active' or 'allowed' — file was not blocked",
            "Windows Defender was disabled before the detection",
            "File spawned from Office, browser, script interpreter, or LOLBin",
            "Command-line contains base64-encoded payload or obfuscated PowerShell",
            "Outbound connection to external IP immediately after detection",
        ],
        "benign_indicators": [
            "File was quarantined immediately",
            "Known authorized security testing tool or EICAR test file",
            "Single detection with no follow-on activity or process creation",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["ransomware", "rat", "trojan", "miner", "infostealer"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) detection state is not quarantined, "
            "(2) AV was disabled before infection, "
            "(3) outbound connections were observed, "
            "(4) this is a server or affects multiple endpoints."
        ),
    },
    {
        "rule_group": "attack",
        "display_name": "Network / Web Attack",
        "threat_description": (
            "Active attack patterns detected in web or network traffic — SQL injection, "
            "XSS, path traversal, command injection, exploit attempts, scanner activity."
        ),
        "kill_chain_phase": "initial_access",
        "investigation_questions": [
            "What attack type was detected — SQLi, XSS, path traversal, RCE, scanner?",
            "What was the HTTP response code? A 200 on an attack payload means it may have succeeded.",
            "What is the source IP — external or internal? Is it a known scanner or pentest tool?",
            "How many requests came from this source? Is it one probe or a sustained attack?",
            "What application or endpoint was targeted?",
            "Were there any other alerts from this source IP across the environment?",
        ],
        "threat_indicators": [
            "HTTP 200 response to an attack payload (potential successful exploitation)",
            "Same source IP seen targeting multiple endpoints or multiple hosts",
            "Attack follows reconnaissance (directory scan, probe requests)",
            "RCE or command injection with outbound connection after request",
            "Attack on a known vulnerable endpoint version",
        ],
        "benign_indicators": [
            "All responses are 400/403/404/405 — attack not landing",
            "Source IP is an authorized security scanner or pentest engagement",
            "Isolated single probe with no follow-on requests",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["web_exploit", "sqli", "rce", "path_traversal", "scanner"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) any payload returned HTTP 200, "
            "(2) the attack appears to have led to code execution, "
            "(3) the source is hitting multiple hosts."
        ),
    },
    {
        "rule_group": "firewall",
        "display_name": "Firewall / Network Anomaly",
        "threat_description": (
            "Firewall drops, port scans, unusual connection patterns, and network-level "
            "anomalies detected by Suricata, Snort, or OS firewall rules."
        ),
        "kill_chain_phase": "command_and_control",
        "investigation_questions": [
            "What is the destination IP and port? Is this expected traffic for this host?",
            "Is the destination external or internal? Is port 4444, 8080, or non-standard HTTPS suspicious?",
            "What process on the host is making these connections?",
            "What is the connection frequency — is this beaconing (regular intervals)?",
            "Is there an unusually large data transfer volume? In which direction?",
            "Are there any DNS queries for unusual or newly-registered domains before the connection?",
        ],
        "threat_indicators": [
            "Connections to external IPs on unusual ports (4444, 1337, non-standard HTTPS)",
            "Regular beaconing pattern — connection every X seconds/minutes",
            "Large outbound data transfer to a new external destination",
            "Process making connections is not a known network-facing application",
            "Connection to IP on threat intelligence blocklist",
            "Destination is a TOR exit node or cloud provider used for C2",
        ],
        "benign_indicators": [
            "Known backup or monitoring service making regular connections",
            "Software update traffic (Windows Update, CDN, vendor cloud)",
            "Internal service-to-service communication on expected ports",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["c2_beacon", "data_exfiltration", "port_scan", "lateral_movement"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) confirmed beaconing pattern, "
            "(2) large outbound data transfer, "
            "(3) destination IP matches threat intelligence, "
            "(4) process making connections is unusual."
        ),
    },
    {
        "rule_group": "syslog",
        "display_name": "System Log Anomaly",
        "threat_description": (
            "Anomalous syslog events — service crashes, kernel errors, audit log tampering, "
            "unexpected system state changes, and OS-level anomalies."
        ),
        "kill_chain_phase": "defense_evasion",
        "investigation_questions": [
            "What specific syslog event triggered this — service crash, kernel message, audit event?",
            "Is this a one-time event or a recurring pattern?",
            "Was the audit log cleared or tampered with (auditd events)?",
            "Are there concurrent alerts on this host suggesting active compromise?",
            "Was there a software deployment, patch, or config change before this event?",
        ],
        "threat_indicators": [
            "Audit log cleared or auditd service stopped",
            "Concurrent authentication or privilege escalation alerts",
            "Repeated service crashes that may indicate process injection",
            "Kernel panic or unexpected kernel module load",
        ],
        "benign_indicators": [
            "Known maintenance activity that explains the anomaly",
            "Service crash matches a known bug in the installed version",
            "Single isolated event with no corroborating alerts",
        ],
        "required_tool_calls": ["get_agent_history"],
        "threat_types": ["audit_tampering", "log_clearing", "service_disruption"],
        "escalation_criteria": (
            "Escalate to L2 if audit logs were cleared, "
            "especially if concurrent with other suspicious activity."
        ),
    },
    {
        "rule_group": "vulnerability",
        "display_name": "Vulnerability / CVE Detection",
        "threat_description": (
            "Known CVE vulnerabilities detected on this endpoint — unpatched software, "
            "exposed services, and exploitable package versions."
        ),
        "kill_chain_phase": "initial_access",
        "investigation_questions": [
            "What CVE was detected? What is the CVSS score?",
            "Is there a known public exploit or PoC available for this CVE?",
            "Is the vulnerable service exposed to the network — especially externally?",
            "Is there any evidence this vulnerability has already been exploited on this host?",
            "What is the patching timeline — has a fix been released and when was it deployed?",
        ],
        "threat_indicators": [
            "CVSS score 9.0 or above",
            "Known public exploit or active exploitation in the wild",
            "Vulnerable service is exposed externally (internet-facing)",
            "Evidence of exploitation: unusual process spawn from the vulnerable service",
            "Multiple hosts share the same unpatched vulnerability (blast radius)",
        ],
        "benign_indicators": [
            "CVSS below 7.0 with no known exploit",
            "Vulnerable service is firewalled and not reachable externally",
            "Patch is already in the deployment pipeline",
        ],
        "required_tool_calls": ["get_agent_history"],
        "threat_types": ["unpatched_vulnerability", "exploit_exposure"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) CVSS 9+ with public exploit, "
            "(2) service is internet-facing, "
            "(3) any exploitation evidence exists."
        ),
    },
    {
        "rule_group": "policy_monitoring",
        "display_name": "Policy / Compliance Violation",
        "threat_description": (
            "Security configuration assessment (SCA) failures, policy violations, "
            "and compliance check failures detected by Wazuh policy monitoring."
        ),
        "kill_chain_phase": "initial_access",
        "investigation_questions": [
            "What specific policy or configuration check failed?",
            "Is this a new failure or a persistent known issue?",
            "Could this misconfiguration be exploited by an attacker?",
            "Is there any evidence this misconfiguration was already abused (concurrent alerts)?",
            "Who is responsible for remediating this — ops, security, or the application team?",
        ],
        "threat_indicators": [
            "Critical SCA check failure (password policy, SSH config, audit config)",
            "Same misconfiguration present across multiple hosts",
            "Concurrent authentication or access alerts that suggest exploitation of the gap",
            "Previously passing check suddenly fails (config was changed)",
        ],
        "benign_indicators": [
            "Known accepted risk with documented exception",
            "Non-critical check failure with no exploitability",
            "Failure is in a development or test environment",
        ],
        "required_tool_calls": ["get_agent_history"],
        "threat_types": ["misconfiguration", "compliance_failure"],
        "escalation_criteria": (
            "Escalate to L2 if a critical policy failure is concurrent with "
            "suspicious access or exploitation evidence."
        ),
    },
    # ── Windows / Active Directory ────────────────────────────────────────────
    {
        "rule_group": "windows",
        "display_name": "Windows Event Log Anomaly",
        "threat_description": (
            "Anomalous Windows Security and System event log entries — failed and successful "
            "logons (4624/4625), account changes (4720/4728/4732), process creation (4688), "
            "scheduled tasks (4698), service installs (7045), PowerShell (4103/4104)."
        ),
        "kill_chain_phase": "execution",
        "investigation_questions": [
            "What is the Windows Event ID? What does it represent?",
            "What account triggered the event? Is it a service account, privileged account, or normal user?",
            "What process or parent process is associated with the event?",
            "Is the command-line argument suspicious — base64, download cradles, LOLBin abuse?",
            "Was this event preceded by an authentication event from an unusual source?",
            "Are there concurrent Sysmon or Defender events on the same host?",
        ],
        "threat_indicators": [
            "Event triggered by SYSTEM or a service account outside a maintenance window",
            "PowerShell with -EncodedCommand, -NonInteractive, or download cradle (IEX, DownloadString)",
            "New service (7045) or scheduled task (4698) created by a non-admin user",
            "Process spawned from Office, browser, PDF reader, or other non-administrative parent",
            "Logon type 3 (network) followed by privilege use from an unexpected source",
            "Event ID 4719 (audit policy changed) or 1102/104 (log cleared)",
        ],
        "benign_indicators": [
            "Known IT management tool (SCCM, Ansible, PDQ, Intune) performing routine operation",
            "Scheduled maintenance or patch cycle",
            "Known service account performing its documented function",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["lolbin_abuse", "scheduled_task_persistence", "service_install", "log_clearing", "powershell_attack"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) audit policy was changed or logs cleared, "
            "(2) new privileged service or scheduled task created, "
            "(3) PowerShell with encoded/obfuscated command, "
            "(4) this is a Domain Controller."
        ),
    },
    {
        "rule_group": "active_directory",
        "display_name": "Active Directory / Kerberos Attack",
        "threat_description": (
            "Active Directory attacks — Kerberoasting, AS-REP Roasting, Pass-the-Hash, "
            "DCSync, Golden Ticket, privilege escalation in AD, sensitive group membership changes."
        ),
        "kill_chain_phase": "privilege_escalation",
        "investigation_questions": [
            "What specific AD event occurred — group membership change, Kerberos ticket request, LDAP query?",
            "Which account or computer object was involved? Is it a service account or privileged account?",
            "Was a sensitive group modified (Domain Admins, Enterprise Admins, Administrators)?",
            "Is there evidence of Kerberoasting — multiple TGS requests for different service accounts?",
            "Is there a DCSync pattern — DRSUAPI replication requests from a non-DC machine?",
            "What host originated the activity? Is it expected to perform AD operations?",
        ],
        "threat_indicators": [
            "DCSync (DRSUAPI GetNCChanges) from a non-domain-controller",
            "Multiple Kerberos TGS requests for different SPNs from a single host",
            "Addition to Domain Admins, Enterprise Admins, or Schema Admins",
            "LDAP query enumerating all users, groups, or ACLs (reconnaissance)",
            "Golden or Silver ticket usage — RC4 encryption where AES is expected",
            "Unexpected machine account creation",
        ],
        "benign_indicators": [
            "Change matches a Change Management ticket",
            "Known monitoring tool performing LDAP queries (Tenable, Qualys, etc.)",
            "AD replication between known DCs",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history", "get_similar_rule_alerts"],
        "threat_types": ["kerberoasting", "dcsync", "golden_ticket", "ad_privilege_escalation", "pass_the_hash"],
        "escalation_criteria": (
            "Escalate to L2 immediately for: DCSync, Golden Ticket, Domain Admin group modification, "
            "or any unauthorized replication. These indicate domain-level compromise."
        ),
    },
    {
        "rule_group": "credential_access",
        "display_name": "Credential Dumping / LSASS Attack",
        "threat_description": (
            "Credential harvesting from memory — LSASS process access, SAM/NTDS dumping, "
            "mimikatz patterns, credential manager access, browser credential theft."
        ),
        "kill_chain_phase": "credential_access",
        "investigation_questions": [
            "What credential store was targeted — LSASS, SAM, NTDS.dit, credential manager, browser?",
            "What process accessed the credential store? Is it a known attacker tool (mimikatz, procdump, comsvcs.dll)?",
            "Was the dump process launched from a suspicious parent (cmd, PowerShell, Office)?",
            "Are there Pass-the-Hash or Pass-the-Ticket indicators shortly after this event?",
            "What accounts could have been captured — local only, or domain accounts cached on this machine?",
            "Has the host been isolated, and have credentials been rotated?",
        ],
        "threat_indicators": [
            "LSASS process accessed by a non-system/non-antivirus process",
            "comsvcs.dll MiniDump, procdump, or Task Manager dump of lsass.exe",
            "Mimikatz command patterns: sekurlsa, lsadump, kerberos::list",
            "SAM or NTDS.dit file copied or accessed outside backup tools",
            "Network logons using NTLM immediately after a potential dump",
            "Browser credential store accessed by a non-browser process",
        ],
        "benign_indicators": [
            "Known EDR or AV product accessing LSASS for monitoring purposes",
            "Authorized memory forensics or incident response activity",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["credential_dumping", "lsass_access", "pass_the_hash", "pass_the_ticket"],
        "escalation_criteria": (
            "Escalate to L2 immediately — credential dumping means ALL passwords on the host "
            "and potentially domain credentials are compromised. Initiate forced password rotation."
        ),
    },
    # ── Lateral Movement ──────────────────────────────────────────────────────
    {
        "rule_group": "lateral_movement",
        "display_name": "Lateral Movement",
        "threat_description": (
            "Movement between hosts within the network — SMB/admin share access, "
            "RDP, WMI, PSExec, WinRM, SSH tunneling, and other internal pivoting techniques."
        ),
        "kill_chain_phase": "lateral_movement",
        "investigation_questions": [
            "What protocol or mechanism was used — SMB, RDP, WMI, PSExec, SSH, WinRM?",
            "What is the source host and destination host? Are these expected to communicate?",
            "What account authenticated during the lateral movement?",
            "Is this the first time this source-to-destination pair has communicated?",
            "What commands or processes executed on the destination host immediately after?",
            "Is there a pattern of this source touching multiple hosts (hop-and-spray)?",
        ],
        "threat_indicators": [
            "Admin share (C$, ADMIN$, IPC$) accessed from a workstation to another workstation",
            "PSExec or WMI command execution on a remote host",
            "RDP connection from a workstation to a server outside business hours",
            "WinRM session from a non-admin workstation",
            "Same account authenticating to 3+ hosts within a short window",
            "New process creation on destination host matching attacker tools",
        ],
        "benign_indicators": [
            "Known IT admin performing documented remote administration",
            "Automated deployment tool (SCCM, Ansible, Puppet) performing its function",
            "Scheduled backup agent connecting to target systems",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history", "get_similar_rule_alerts"],
        "threat_types": ["smb_lateral_movement", "rdp_lateral_movement", "wmi_execution", "psexec", "winrm_abuse"],
        "escalation_criteria": (
            "Escalate to L2 if: (1) movement confirmed between multiple hosts, "
            "(2) destination is a server, database, or domain controller, "
            "(3) credentials used appear compromised from a prior event."
        ),
    },
    # ── Persistence ───────────────────────────────────────────────────────────
    {
        "rule_group": "persistence",
        "display_name": "Persistence Mechanism",
        "threat_description": (
            "Attacker persistence mechanisms — new cron jobs, Windows scheduled tasks, "
            "startup registry keys, service installs, SSH authorized_keys modification, "
            "boot sector changes, and other long-term access techniques."
        ),
        "kill_chain_phase": "persistence",
        "investigation_questions": [
            "What persistence mechanism was established — cron, scheduled task, service, registry run key, SSH key?",
            "What payload does the persistence mechanism execute?",
            "What user or process created the persistence entry?",
            "When was it created — does it match a known deployment or admin activity?",
            "Is the payload a known malicious binary (hash check), a script, or a LOLBin?",
            "Are there other persistence mechanisms on the same host?",
        ],
        "threat_indicators": [
            "Cron job or scheduled task created by a non-root/non-admin user",
            "New entry in HKCU/HKLM Run or RunOnce by a non-system process",
            "SSH authorized_keys modified for root or service accounts",
            "New service installed with a path pointing to a temp or user directory",
            "Payload in %TEMP%, %APPDATA%, /tmp, or /dev/shm",
            "Multiple persistence mechanisms created in a short window (belt-and-suspenders)",
        ],
        "benign_indicators": [
            "Known software installer or package manager creating legitimate entries",
            "Deployment automation (Ansible playbook, Chef recipe) creating documented entries",
            "IT admin adding monitoring agent startup entries",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["cron_persistence", "scheduled_task_persistence", "registry_persistence", "service_persistence", "ssh_key_backdoor"],
        "escalation_criteria": (
            "Escalate to L2 if multiple persistence mechanisms are found, "
            "or if persistence was established on a server or domain controller."
        ),
    },
    # ── Exfiltration ──────────────────────────────────────────────────────────
    {
        "rule_group": "exfiltration",
        "display_name": "Data Exfiltration",
        "threat_description": (
            "Indicators of data being exfiltrated — unusually large outbound transfers, "
            "data staged in temp directories, archive creation, cloud upload tools, "
            "DNS tunneling, and email-based exfiltration."
        ),
        "kill_chain_phase": "exfiltration",
        "investigation_questions": [
            "What is the volume and destination of the outbound transfer?",
            "What data or files appear to have been staged or archived before transfer?",
            "What tool or process is performing the transfer — curl, wget, ftp, cloud CLI, custom binary?",
            "Is the destination a known cloud provider, file-sharing site, or unknown IP?",
            "What was the user's activity in the hours leading up to this event?",
            "Are there signs of data staging — archive creation, file collection to a single directory?",
        ],
        "threat_indicators": [
            "Transfer volume significantly above baseline for this host",
            "Data sent to a newly-registered domain or unknown IP",
            "Archive (zip, rar, 7z, tar) created in a temp or desktop directory",
            "Cloud storage CLI (aws s3 cp, rclone, mega-put) run by a non-service user",
            "DNS queries with unusually long hostnames or high entropy subdomains (DNS tunneling)",
            "Email with large attachment sent to external personal address",
        ],
        "benign_indicators": [
            "Known backup job performing scheduled transfer to authorized destination",
            "Developer pushing code to authorized repository",
            "Business-sanctioned cloud sync tool operating normally",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["data_exfiltration", "dns_tunneling", "cloud_exfiltration", "email_exfiltration"],
        "escalation_criteria": (
            "Escalate to L2 immediately if: (1) confirmed transfer of sensitive data, "
            "(2) destination is unknown or threat-intelligence-flagged, "
            "(3) volume exceeds 1GB."
        ),
    },
    # ── Ransomware ────────────────────────────────────────────────────────────
    {
        "rule_group": "ransomware",
        "display_name": "Ransomware Activity",
        "threat_description": (
            "Ransomware-specific behaviors — mass file renaming or encryption, "
            "shadow copy deletion, ransom note creation, backup destruction, "
            "and volume shadow service (VSS) abuse."
        ),
        "kill_chain_phase": "impact",
        "investigation_questions": [
            "Are files being renamed with a new extension (encryption indicator)?",
            "Was vssadmin.exe, wbadmin, or bcdedit run to delete backups or shadow copies?",
            "Is there a ransom note file created on the filesystem?",
            "What process is responsible for the mass file access or modification?",
            "What is the blast radius — how many files and which directories are affected?",
            "Is this spreading to network shares or other hosts?",
        ],
        "threat_indicators": [
            "Mass file rename or modification — hundreds of files in seconds",
            "Shadow copy deletion: vssadmin delete shadows, wbadmin delete catalog, bcdedit /set recoveryenabled no",
            "Ransom note file created (README.txt, DECRYPT_*.txt, !!! HOW TO DECRYPT !!!.txt)",
            "Process making rapid file I/O across multiple directories",
            "Network shares being encrypted from this host",
            "Volume Shadow Service (VSS) stopped or disabled",
        ],
        "benign_indicators": [
            "Authorized file migration or bulk rename tool running during maintenance",
            "Backup software performing a backup operation (heavy file I/O)",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history", "get_similar_rule_alerts"],
        "threat_types": ["ransomware", "file_encryption", "backup_destruction"],
        "escalation_criteria": (
            "CRITICAL — escalate to L2 and invoke IR procedure IMMEDIATELY. "
            "Isolate the host from the network. Do not reboot. Preserve memory and disk image."
        ),
    },
    # ── Reconnaissance / Discovery ────────────────────────────────────────────
    {
        "rule_group": "recon",
        "display_name": "Reconnaissance / Discovery",
        "threat_description": (
            "Internal network and host discovery — port scans, host enumeration, "
            "user/group enumeration, network share enumeration, service discovery, "
            "and OS fingerprinting from within the network."
        ),
        "kill_chain_phase": "discovery",
        "investigation_questions": [
            "What type of discovery is occurring — port scan, user enum, share enum, DNS brute force?",
            "What host is performing the discovery and is this expected behavior?",
            "What is the scope — a single target or a wide sweep of the network?",
            "What tool or command is being used (nmap, net view, nltest, BloodHound, ADExplorer)?",
            "Is this the first time this host has performed this type of activity?",
            "Is this discovery correlated with a prior authentication event (attacker already inside)?",
        ],
        "threat_indicators": [
            "Single host scanning multiple IPs or ports within a short window",
            "AD enumeration tools: BloodHound, ldapdomaindump, PowerView, ADExplorer",
            "net commands: net user, net group, net localgroup, net share, net view",
            "nltest queries targeting domain controllers",
            "Internal port sweep across a /24 or larger subnet",
            "Discovery immediately following an authentication event from an unknown source",
        ],
        "benign_indicators": [
            "Authorized vulnerability scanner (Nessus, Qualys, Rapid7) on schedule",
            "Network management tool performing routine discovery",
            "IT admin performing documented network audit",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history", "get_similar_rule_alerts"],
        "threat_types": ["port_scan", "host_discovery", "ad_enumeration", "share_enumeration"],
        "escalation_criteria": (
            "Escalate to L2 if discovery tools are used by a non-admin account, "
            "or if discovery immediately follows a suspicious authentication event."
        ),
    },
    # ── Container / Cloud ─────────────────────────────────────────────────────
    {
        "rule_group": "docker",
        "display_name": "Container / Docker Security",
        "threat_description": (
            "Container security events — privilege escalation from container to host, "
            "sensitive host path mounts, privileged container creation, "
            "Docker socket abuse, and container escape attempts."
        ),
        "kill_chain_phase": "privilege_escalation",
        "investigation_questions": [
            "What specific container event occurred — escape attempt, privileged flag, volume mount?",
            "Is the container running with --privileged or with a sensitive host path mounted (/var/run/docker.sock, /, /etc)?",
            "What image is running and from which registry? Is it a trusted, signed image?",
            "Is there any process inside the container attempting to access host namespace?",
            "What user/account launched this container and are they authorized?",
            "Are there any processes spawned on the host from a container process (container escape)?",
        ],
        "threat_indicators": [
            "Container running with --privileged flag",
            "Docker socket (/var/run/docker.sock) mounted inside a container",
            "Host root filesystem (/) or /etc mounted inside a container",
            "nsenter or chroot used from within a container to access host namespace",
            "New process on the host spawned from a container PID namespace",
            "Unexpected image pulled from an external or unknown registry",
        ],
        "benign_indicators": [
            "Known CI/CD system (Jenkins, GitLab Runner) using Docker-in-Docker with documented configuration",
            "Authorized monitoring agent running with elevated permissions",
        ],
        "required_tool_calls": ["get_related_alerts", "get_agent_history"],
        "threat_types": ["container_escape", "privileged_container", "docker_socket_abuse"],
        "escalation_criteria": (
            "Escalate to L2 if container escape is confirmed or Docker socket is compromised — "
            "this gives attacker full host access."
        ),
    },
]


async def seed_investigation_templates(db: AsyncSession) -> None:
    inserted = 0
    for t in TEMPLATES:
        existing = await db.execute(
            select(InvestigationTemplate).where(
                InvestigationTemplate.rule_group == t["rule_group"]
            )
        )
        if existing.scalar_one_or_none():
            continue
        row = InvestigationTemplate(
            rule_group=t["rule_group"],
            display_name=t["display_name"],
            threat_description=t["threat_description"],
            kill_chain_phase=t.get("kill_chain_phase"),
            investigation_questions=json.dumps(t["investigation_questions"]),
            threat_indicators=json.dumps(t["threat_indicators"]),
            benign_indicators=json.dumps(t["benign_indicators"]),
            required_tool_calls=json.dumps(t.get("required_tool_calls", [])),
            threat_types=json.dumps(t.get("threat_types", [])),
            escalation_criteria=t.get("escalation_criteria"),
        )
        db.add(row)
        inserted += 1
    if inserted:
        try:
            await db.commit()
            logger.info("Seeded %d investigation templates", inserted)
        except IntegrityError:
            await db.rollback()
            logger.debug("Investigation templates already seeded by another worker — skipping")
