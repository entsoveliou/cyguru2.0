"""
Seed / upsert all RuleTriageConfig rows for the 123 important Wazuh rules.

Run once on each new deployment:
  docker exec cyguru2-backend-1 python -c "
      import asyncio
      from app.services.seed_triage_config import seed
      asyncio.run(seed())
  "

Or called automatically from main.py lifespan.
"""
import json
import logging
import uuid
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert

from app.models.knowledge_models import RuleTriageConfig, RulePlaybook

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Condition presets (reused across rules)
# ---------------------------------------------------------------------------
_COND_EXTERNAL_IP = json.dumps({
    "external_ip_is_threat": True,
    "target_privileged_user_is_threat": True,
    "privileged_users": ["root", "admin", "administrator", "Administrator", "system"],
})

_COND_PRIVUSER_ONLY = json.dumps({
    "external_ip_is_threat": False,
    "target_privileged_user_is_threat": True,
    "privileged_users": ["root", "admin", "administrator", "Administrator", "system"],
})

# ---------------------------------------------------------------------------
# Seed data — one entry per rule
# Format: (rule_id, bypass_llm, override_verdict, min_fp_confidence,
#           min_iterations, conditions_json, escalation_note, priority)
# ---------------------------------------------------------------------------
_RULES: list[tuple] = [

    # ── LEVEL 15 — always threat, no LLM ────────────────────────────────────
    ("31168",  True,  "threat", 99, 1, None,
     "Shellshock — remote code execution via CGI env injection. Isolate immediately.", "P1"),
    ("31169",  True,  "threat", 99, 1, None,
     "Shellshock variant — treat identically to 31168.", "P1"),
    ("92656",  True,  "threat", 99, 1, None,
     "RDP loopback tunnel — stolen credential reverse tunnel. Network-isolate endpoint.", "P1"),
    ("92309",  True,  "threat", 99, 1, None,
     "COM Hijacking registry entry — persistent malware. Remove entry and quarantine.", "P1"),
    ("92655",  True,  "threat", 99, 1, None,
     "PrinterNightmare (CVE-2021-34527) — patch immediately, isolate if exploited.", "P1"),
    ("92064",  True,  "threat", 99, 1, None,
     "RTLO filename masquerade — file disguised as innocuous type. Sandbox and quarantine.", "P1"),
    ("92081",  True,  "threat", 99, 1, None,
     "Rundll32 LOLBin with suspicious extension — likely reflective DLL load.", "P1"),
    ("92060",  True,  "threat", 99, 1, None,
     "RTLO process spawn — masqueraded binary spawning child processes.", "P1"),
    ("92104",  True,  "threat", 99, 1, None,
     "Suspicious binary network connection — likely C2 beaconing. Block outbound.", "P1"),
    ("92048",  True,  "threat", 99, 1, None,
     "Office → mshta.exe — phishing-delivered payload. Quarantine and check email gateway.", "P1"),
    ("92109",  True,  "threat", 99, 1, None,
     "RDP loopback network activity — confirm reverse tunnel, block lateral movement.", "P1"),
    ("40501",  True,  "threat", 99, 1, None,
     "Exploit followed by account creation — confirmed compromise. Incident response immediately.", "P1"),

    # ── LEVEL 14 — always threat ─────────────────────────────────────────────
    ("92044",  True,  "threat", 99, 1, None,
     "Netsh opened VNC port — remote access backdoor. Remove rule and audit connections.", "P1"),
    ("91823",  True,  "threat", 99, 1, None,
     "PowerShell Invoke-Command lateral movement via WinRM. Isolate source host.", "P1"),
    ("92920",  True,  "threat", 99, 1, None,
     "Process accessed RDP session — injection into termsrv.exe. Full forensic capture.", "P1"),
    ("62113",  True,  "threat", 99, 1, None,
     "Defender detected HIGH severity malware. Quarantine immediately, full scan.", "P1"),
    ("92045",  True,  "threat", 99, 1, None,
     "Reg.exe .reg file from suspicious path — registry persistence. Remove and audit.", "P1"),
    ("92026",  True,  "threat", 99, 1, None,
     "SAM hive dump via reg.exe — all local credentials compromised. Force password reset.", "P1"),
    ("92024",  True,  "threat", 99, 1, None,
     "SAM hive copied from VSS via PowerShell — domain creds possibly exposed.", "P1"),
    ("91803",  True,  "threat", 99, 1, None,
     "PowerShell screen capture — active surveillance. User activity monitored by attacker.", "P1"),
    ("92059",  True,  "threat", 99, 1, None,
     "Application Compatibility Shim persistence — encoded PS in registry. Remove shim.", "P1"),
    ("92056",  True,  "threat", 99, 1, None,
     "PowerShell UAC bypass via auto-elevated utility. Check for follow-on privileged actions.", "P1"),
    ("92062",  True,  "threat", 99, 1, None,
     "PowerShell at HIGH integrity from suspicious parent — privilege escalation chain.", "P1"),
    ("5714",   True,  "threat", 99, 1, None,
     "SSH CRC-32 Compensation exploit attempt. Patch sshd immediately, check for compromise.", "P1"),
    ("5707",   True,  "threat", 99, 1, None,
     "OpenSSH challenge-response exploit attempt. Patch and audit SSH sessions.", "P1"),
    ("92054",  True,  "threat", 99, 1, None,
     "Suspicious .js payload via LOLBin — script-based execution chain.", "P1"),

    # ── LEVEL 13 — Defender disabled: always threat ──────────────────────────
    ("92018",  True,  "threat", 99, 1, None,
     "CertUtil decoding binary — LOLBin payload drop. Scan decoded file immediately.", "P1"),
    ("92019",  True,  "threat", 99, 1, None,
     "Defender executed from non-standard path — DLL side-loading attack.", "P1"),
    ("92016",  True,  "threat", 99, 1, None,
     "Masqueraded CertUtil — double evasion, payload delivery. Quarantine immediately.", "P1"),
    ("92017",  True,  "threat", 99, 1, None,
     "Masqueraded CertUtil decoding binary — highest confidence payload delivery.", "P1"),
    ("23506",  True,  "threat", 99, 1, None,
     "CVSS Critical CVE on live package. Patch immediately — assess for exploitation.", "P1"),
    ("92011",  True,  "threat", 99, 1, None,
     "Defender script scanning disabled via PS — attacker preparing script execution.", "P1"),
    ("92010",  True,  "threat", 99, 1, None,
     "Defender download scanning disabled via PS — bypass for file delivery.", "P1"),
    ("92009",  True,  "threat", 99, 1, None,
     "Defender IPS disabled via PS — intrusion prevention removed.", "P1"),
    ("92012",  True,  "threat", 99, 1, None,
     "Defender Controlled Folder Access disabled — ransomware preparation.", "P1"),
    ("92015",  True,  "threat", 99, 1, None,
     "Defender sample submission disabled — attacker hiding from cloud analysis.", "P1"),
    ("92013",  True,  "threat", 99, 1, None,
     "Defender network protection disabled — C2 traffic no longer blocked.", "P1"),
    ("92014",  True,  "threat", 99, 1, None,
     "MAPS/cloud protection disabled via PS — Defender flying blind.", "P1"),

    # ── LEVEL 12 — Group changes: bypass LLM, always threat ──────────────────
    # Critical groups (Domain Admins, Schema Admins, Enterprise Admins, DCs) — P1
    ("60156",  True,  "threat", 99, 1, None,
     "Enterprise Domain Controllers group changed. Verify via change mgmt — escalate if unplanned.", "P1"),
    ("60159",  True,  "threat", 99, 1, None,
     "Domain Admins group changed — highest AD privilege. Mandatory Tier 2 review.", "P1"),
    ("60164",  True,  "threat", 99, 1, None,
     "Domain Controllers group changed. Verify via change mgmt.", "P1"),
    ("60166",  True,  "threat", 99, 1, None,
     "Schema Admins changed — forest-wide schema access. Escalate to Tier 3 immediately.", "P1"),
    ("60167",  True,  "threat", 99, 1, None,
     "Enterprise Admins changed — forest-level privilege. Escalate to Tier 3 immediately.", "P1"),
    ("60187",  True,  "threat", 99, 1, None,
     "Enterprise RODC group changed. Verify — RODC credential replication risk.", "P1"),

    # High-privilege groups — P2, LLM allowed but high bar
    ("60154",  False, None,     92, 2, None,
     "Local Administrators group changed. Verify authorization, check if scheduled maintenance.", "P2"),
    ("60162",  False, None,     90, 2, None,
     "Domain Guests changed — could allow unintended network access.", "P2"),
    ("60171",  False, None,     90, 2, None,
     "Guests group changed. Verify — may indicate unauthorized guest access setup.", "P2"),
    ("60176",  False, None,     92, 2, None,
     "Backup Operators changed — can bypass NTFS permissions for data access.", "P2"),
    ("18217",  False, None,     92, 2, None,
     "Windows Administrators group changed. Cross-check with change management.", "P2"),
    ("18222",  False, None,     95, 2, None,
     "Domain Admins group changed (Windows event). Mandatory Tier 2 review.", "P1"),
    ("18227",  False, None,     95, 2, None,
     "Domain Controllers group changed (Windows event).", "P1"),
    ("18229",  False, None,     95, 2, None,
     "Schema Admins changed (Windows event). Escalate immediately.", "P1"),
    ("18230",  False, None,     95, 2, None,
     "Enterprise Admins changed (Windows event). Escalate immediately.", "P1"),
    ("18234",  False, None,     88, 2, None,
     "Guests group changed (Windows event).", "P2"),
    ("18239",  False, None,     92, 2, None,
     "Backup Operators changed (Windows event).", "P2"),

    # Lateral movement / credential access via service install
    ("92650",  True,  "threat", 99, 1, None,
     "Service created from admin share — PsExec-style lateral movement. Isolate source.", "P1"),
    ("92602",  True,  "threat", 99, 1, None,
     "Impacket Python script — pass-the-hash or stolen credential use.", "P1"),

    # Log clearing — always threat
    ("60117",  True,  "threat", 99, 1, None,
     "Windows Security log cleared — evidence destruction in progress. Escalate immediately.", "P1"),
    ("80740",  True,  "threat", 99, 1, None,
     "Auditd replay attack detected. Investigate Kerberos tickets and service accounts.", "P1"),

    # ── LEVEL 10–11 ──────────────────────────────────────────────────────────
    ("60203",  False, None,     85, 2, _COND_PRIVUSER_ONLY,
     "Multiple failed privileged operations. Check if admin tool malfunction or attacker.", "P2"),
    ("60204",  False, None,     88, 2, _COND_EXTERNAL_IP,
     "Windows brute force. External source = threat; internal source needs LLM context.", "P2"),
    ("60196",  True,  "threat", 99, 1, None,
     "Possible Kerberos replay attack on DC. Investigate golden/silver ticket.", "P1"),
    ("60195",  True,  "threat", 99, 1, None,
     "Kerberos decryption integrity failure on DC. Possible forged ticket.", "P1"),
    ("31152",  False, None,     80, 2, _COND_EXTERNAL_IP,
     "Multiple SQL injection attempts. Automated scanner or targeted exploitation.", "P2"),
    ("40601",  False, None,     80, 2, _COND_EXTERNAL_IP,
     "Network scan detected. External scanner = threat; internal may be authorized.", "P2"),
    ("91845",  False, None,     85, 2, None,
     "Outlook add-in loaded by PS — email collection prep. Check for data exfil.", "P2"),
    ("91810",  True,  "threat", 99, 1, None,
     "PS CreateThread API — shellcode injection via PowerShell. Full DFIR.", "P1"),
    ("91846",  False, None,     85, 2, None,
     ".NET compression via PS — staged data for exfil. Check outbound traffic.", "P2"),
    ("23505",  False, None,     75, 1, None,
     "CVSS High CVE. Patch within SLA — check if service is internet-facing.", "P2"),
    ("92079",  True,  "threat", 99, 1, None,
     "Rundll32 from non-standard directory — ISO/LNK execution chain.", "P1"),
    ("92078",  True,  "threat", 99, 1, None,
     "Cmd.exe from non-standard directory — ISO/LNK execution chain.", "P1"),
    ("92043",  False, None,     85, 2, None,
     "Netsh firewall rule added. Verify port/application — could be authorized change.", "P2"),
    ("92041",  True,  "threat", 99, 1, None,
     "Base64 in Windows registry — fileless payload. Decode and analyze content.", "P1"),
    ("92153",  True,  "threat", 99, 1, None,
     "VaultCli.dll loaded — Credential Manager dump. All stored credentials compromised.", "P1"),
    ("92077",  False, None,     82, 2, None,
     "WMI AV product discovery — attacker profiling defenses. Check for recon chain.", "P2"),
    ("80721",  True,  "threat", 99, 1, None,
     "User became root on Linux — privilege escalation. Audit sudo/SUID abuse.", "P1"),
    ("80710",  True,  "threat", 99, 1, None,
     "NIC set to promiscuous mode — packet sniffing. Identify capturing process.", "P1"),
    ("80731",  True,  "threat", 99, 1, None,
     "SELinux disabled — mandatory access control removed. Policy tampered.", "P1"),
    ("5712",   False, None,     90, 2, _COND_EXTERNAL_IP,
     "SSH brute force on non-existent user — username harvesting from external IP.", "P2"),
    ("5720",   False, None,     92, 2, _COND_EXTERNAL_IP,
     "SSH brute force in progress. External IP + root target = definite threat.", "P2"),
    ("5763",   False, None,     90, 2, _COND_EXTERNAL_IP,
     "SSH auth failure brute force. External source escalates automatically.", "P2"),
    ("5703",   False, None,     88, 2, _COND_EXTERNAL_IP,
     "SSH reverse lookup errors — possible breakin attempt.", "P2"),
    ("5705",   False, None,     88, 2, _COND_EXTERNAL_IP,
     "SSH login timeouts — possible slow scan or exploit attempt.", "P2"),
    ("91809",  False, None,     85, 2, None,
     "PS Base64 decoding — obfuscated payload. Decode and assess content.", "P2"),
    ("62157",  True,  "threat", 99, 1, None,
     "Defender AV scanning disabled. Re-enable immediately and audit what ran during downtime.", "P1"),
    ("62159",  True,  "threat", 99, 1, None,
     "Defender virus scanning disabled. Re-enable and scan immediately.", "P1"),
    ("60192",  False, None,     88, 2, None,
     "Event Log Readers group changed — attacker gaining audit log access.", "P2"),
    ("60165",  False, None,     90, 2, None,
     "Cert Publishers changed — PKI infrastructure control risk.", "P2"),
    ("60168",  False, None,     92, 2, None,
     "Group Policy Creator Owners changed — GPO attack vector.", "P1"),
    ("60172",  False, None,     85, 2, None,
     "Power Users group changed.", "P2"),
    ("60173",  False, None,     88, 2, None,
     "Account Operators changed — can create/modify most AD accounts.", "P2"),
    ("60174",  False, None,     88, 2, None,
     "Server Operators changed — can run services and log on to DCs locally.", "P2"),
    ("60177",  False, None,     85, 2, None,
     "Replicators group changed — domain replication privilege.", "P2"),
    ("60179",  False, None,     85, 2, None,
     "Remote Desktop Users group changed — RDP access expanded.", "P2"),
    ("60180",  False, None,     85, 2, None,
     "Network Config Operators changed — network settings manipulation risk.", "P2"),
    ("18240",  False, None,     85, 2, None,
     "Windows: Replicators group changed.", "P2"),
    ("18236",  False, None,     88, 2, None,
     "Windows: Account Operators changed.", "P2"),
    ("18237",  False, None,     88, 2, None,
     "Windows: Server Operators changed.", "P2"),
    ("18242",  False, None,     85, 2, None,
     "Windows: Remote Desktop Users changed.", "P2"),
    ("18243",  False, None,     85, 2, None,
     "Windows: Network Config Operators changed.", "P2"),
    ("18244",  False, None,     92, 2, None,
     "Windows: Incoming Forest Trust Builders changed — domain trust manipulation.", "P1"),
    ("18253",  False, None,     90, 2, None,
     "Windows: Allowed RODC Password Replication Group changed.", "P2"),
    ("18254",  False, None,     90, 2, None,
     "Windows: Denied RODC Password Replication Group changed.", "P2"),

    # ── LEVEL 9 — medium ─────────────────────────────────────────────────────
    ("60115",  False, None,     80, 2, _COND_PRIVUSER_ONLY,
     "Account locked out — multiple failures. Privileged account lockout = escalate.", "P3"),
    ("18116",  False, None,     80, 2, _COND_PRIVUSER_ONLY,
     "Windows account locked out. Check if brute force pattern across multiple accounts.", "P3"),
    ("18118",  True,  "threat", 99, 1, None,
     "Windows audit log cleared — evidence destruction. Escalate immediately.", "P1"),
    ("19011",  False, None,     70, 1, None,
     "SCA check switched from PASS to FAIL — config drift or tampering. Review change.", "P3"),

    # ── LEVEL 7–8 — medium ───────────────────────────────────────────────────
    ("92023",  True,  "threat", 99, 1, None,
     "PS accessing VSS + SAM hive — credential dump preparation. Full DFIR.", "P1"),
    ("60109",  False, None,     75, 1, None,
     "User account created/enabled. Verify via HR/change management.", "P3"),
    ("60110",  False, None,     72, 1, None,
     "User account changed. Verify authorization.", "P3"),
    ("60111",  False, None,     72, 1, None,
     "User account disabled/deleted. Verify — could be offboarding or attacker cleanup.", "P3"),
    ("60112",  False, None,     85, 2, None,
     "Audit policy changed — scope of logging modified. Verify via change mgmt.", "P2"),
    ("60134",  False, None,     75, 1, None,
     "Security-enabled group created. Verify authorization.", "P3"),
    ("60135",  False, None,     78, 1, None,
     "Security-enabled group deleted. Verify — could be attacker removing audit group.", "P3"),
    ("60227",  False, None,     72, 1, None,
     "USB device connected. Check if authorized, review files copied.", "P3"),
    ("80713",  False, None,     78, 1, None,
     "File made executable on Linux. Verify what process and what binary.", "P3"),
    ("80714",  False, None,     78, 1, None,
     "File/dir access ended abnormally on Linux. Check for tampering.", "P3"),
    ("80717",  False, None,     82, 2, None,
     "RBAC failure on Linux — unauthorized role access attempt.", "P2"),
    ("5758",   False, None,     85, 2, _COND_EXTERNAL_IP,
     "SSH max auth attempts exceeded. External source escalates automatically.", "P2"),
    ("5701",   False, None,     80, 2, _COND_EXTERNAL_IP,
     "SSH version gathering / scan detected. Likely reconnaissance.", "P2"),
    ("92080",  False, None,     78, 2, None,
     "WMI system info discovery — attacker enumerating environment.", "P2"),
    ("80793",  False, None,     72, 1, None,
     "Account locked via passwd on Linux. Verify — could be lockout or attacker.", "P3"),
    ("80794",  False, None,     72, 1, None,
     "Account unlocked via passwd on Linux. Verify who and why.", "P3"),
]


async def seed(db: AsyncSession) -> int:
    """
    Upsert all triage configs using a single atomic INSERT ... ON CONFLICT DO UPDATE.
    Safe to call concurrently from multiple workers.
    Returns count of rows upserted.
    """
    now = datetime.utcnow()
    values = [
        {
            "id": uuid.uuid4(),
            "rule_id": row[0],
            "bypass_llm": row[1],
            "override_verdict": row[2],
            "min_fp_confidence": row[3],
            "min_iterations": row[4],
            "conditions": row[5],
            "escalation_note": row[6],
            "priority": row[7],
            "created_at": now,
            "updated_at": now,
        }
        for row in _RULES
    ]

    base_stmt = insert(RuleTriageConfig).values(values)
    stmt = base_stmt.on_conflict_do_update(
        index_elements=["rule_id"],
        set_={
            "bypass_llm": base_stmt.excluded.bypass_llm,
            "override_verdict": base_stmt.excluded.override_verdict,
            "min_fp_confidence": base_stmt.excluded.min_fp_confidence,
            "min_iterations": base_stmt.excluded.min_iterations,
            "conditions": base_stmt.excluded.conditions,
            "escalation_note": base_stmt.excluded.escalation_note,
            "priority": base_stmt.excluded.priority,
            "updated_at": now,
        },
    )
    await db.execute(stmt)
    await db.commit()
    logger.info("Triage config seed: %d rules upserted", len(values))
    return len(values)


async def seed_playbooks(db: AsyncSession) -> int:
    """
    Upsert all RulePlaybook rows from important_rules.py metadata.
    Atomic upsert — safe for concurrent workers.
    Returns count of rows upserted.
    """
    from app.services.important_rules import IMPORTANT_RULES

    now = datetime.utcnow()
    values = [
        {
            "id": uuid.uuid4(),
            "rule_id": rule_id,
            "description": meta["description"],
            "severity": meta["severity"],
            "category": meta["category"],
            "mitre_ids": ",".join(meta["mitre"]) if meta.get("mitre") else None,
            "steps": json.dumps(meta["analysis_steps"]),
            "created_at": now,
            "updated_at": now,
        }
        for rule_id, meta in IMPORTANT_RULES.items()
    ]

    base_stmt = insert(RulePlaybook).values(values)
    stmt = base_stmt.on_conflict_do_update(
        index_elements=["rule_id"],
        set_={
            "description": base_stmt.excluded.description,
            "severity": base_stmt.excluded.severity,
            "category": base_stmt.excluded.category,
            "mitre_ids": base_stmt.excluded.mitre_ids,
            "steps": base_stmt.excluded.steps,
            "updated_at": now,
        },
    )
    await db.execute(stmt)
    await db.commit()
    logger.info("Playbook seed: %d rules upserted", len(values))
    return len(values)
