# Cyguru 2.0

AI-powered security operations platform built on top of Wazuh. Ingests alerts from your Wazuh deployment, runs automated triage and incident correlation using LLM analysis, and surfaces actionable incidents to your security team.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        cyguru2 stack                            │
│                                                                 │
│  ┌──────────┐    ┌───────────┐    ┌──────────┐    ┌─────────┐  │
│  │ Frontend │◄──►│  Backend  │◄──►│ Caching  │◄──►│  Redis  │  │
│  │ Next.js  │    │  FastAPI  │    │ FastAPI  │    │  7.x    │  │
│  └──────────┘    └─────┬─────┘    └──────────┘    └─────────┘  │
│       │                │                                        │
│       │          ┌─────▼─────┐    ┌──────────┐                 │
│       │          │ Scheduler │    │ Postgres │                  │
│       │          │ APScheduler│◄──►│   16     │                 │
│       │          └─────┬─────┘    └──────────┘                 │
│       │                │                                        │
│  ┌────▼────┐    ┌──────▼──────┐                                 │
│  │  nginx  │    │   Ollama    │  (local LLM, optional)          │
│  └─────────┘    └─────────────┘                                 │
└─────────────────────────────────────────────────────────────────┘
          │                        │
          ▼                        ▼
   Wazuh Stack              Cyguru Cloud API
   (optional bundle          cyguru-api.savvel.com
    or external)             88 CVEs · 1681 SCA checks
                             123 playbooks · 123 triage configs
```

### Services

| Service | Port (internal) | Purpose |
|---|---|---|
| `backend` | 8000 | Core API — auth, incidents, agents, alerts, orgs |
| `frontend` | 3000 | Next.js dashboard (served via nginx) |
| `scheduler` | 8001 | Background jobs — alert bot, incident sync, cleanup |
| `caching` | 8002 | Redis-backed response cache |
| `postgres` | 5432 | Primary database |
| `redis` | 6379 | Cache + pub/sub |
| `ollama` | 11434 | Local LLM for AI analyst (optional) |
| `nginx` | 80 / 443 | Reverse proxy + TLS termination |
| `mailpit` | 8025 | Dev SMTP UI (dev only — replace with real SMTP in production) |

### Wazuh Bundle (optional)

Included in `docker-compose.wazuh.yml` for teams without an existing Wazuh deployment:

| Service | Port | Purpose |
|---|---|---|
| `wazuh-manager` | 1514, 1515, 55000 | SIEM engine + agent enrollment |
| `wazuh-indexer` | 9200 | OpenSearch — alert storage |
| `wazuh-dashboard` | 5601 | Wazuh web UI |
| `wazuh-alert-bridge` | — | Syncs alert logs to indexer |

---

## How It Works

### Alert → Incident Pipeline

1. **Wazuh** collects events from enrolled agents and writes alerts to OpenSearch.
2. **Scheduler / alert_bot** queries OpenSearch every 60 seconds for alerts matching known rule IDs, groups them by agent and rule, and fires email notifications.
3. **Scheduler / incident_sync** runs every 60 seconds, calls `POST /api/v1/internal/incidents/sync` on the backend, which:
   - Fetches recent Wazuh alerts via the Wazuh REST API
   - Looks up triage configuration for each rule (cloud API first, local DB fallback)
   - For rules with `bypass_llm=True` and high confidence, auto-classifies the incident (true/false positive) without calling the LLM
   - For everything else, runs the incident through Ollama (or Claude if configured) for AI-powered triage
   - Fetches the response playbook from the cloud API and attaches it to the incident
4. Incidents surface in the **Incidents** page with status, severity, MITRE ATT&CK mapping, recommended playbook steps, and analyst notes.

### Cloud Knowledge API

cyguru2 fetches enrichment data from `cyguru-api.savvel.com` at analysis time:

- **CVE definitions** — 88 CVEs with CVSS scores, affected packages, remediation steps
- **SCA guidance** — 1681 SCA check definitions with remediation
- **Rule playbooks** — 123 response playbooks keyed by Wazuh rule ID, with MITRE IDs and step-by-step response instructions
- **Triage configs** — 123 rule configs controlling LLM bypass, false-positive confidence thresholds, escalation notes, and priority (P1–P3)

All cloud API calls fall back to the local knowledge DB if the cloud is unreachable or the API key is not set.

### Analysis Modes

Controlled by `ANALYSIS_MODE` in `.env`:

| Mode | Behaviour |
|---|---|
| `EXCEL_ONLY` | Rule-based triage only — no LLM calls |
| `EXCEL_LLM_FALLBACK` | Rule-based first; LLM used when rule confidence is low |
| `LLM_ONLY` | Every incident goes through the LLM |

---

## Agentic L1 SOC Analysis

cyguru2 ships a full **Level-1 SOC analyst replacement** built on an agentic AI loop. Rather than a single prompt-and-response, the LLM autonomously calls investigation tools, gathers evidence across multiple turns, and produces a structured report — the same workflow a human L1 analyst follows.

### How It Works

```
Alert received
     │
     ▼
Load InvestigationTemplate        ← per-rule-group framework from knowledge DB
     │
     ▼
Build system prompt               ← inject template: questions, indicators, escalation criteria
     │
     ┌────────────────────────────────────────────┐
     │  Agentic loop (max 8 iterations)           │
     │                                            │
     │  LLM thinks → calls a tool                 │
     │  ├─ query_opensearch       raw ES query    │
     │  ├─ get_related_alerts     same agent/time │
     │  ├─ get_agent_history      host baseline   │
     │  └─ get_similar_rule_alerts cross-org freq │
     │                                            │
     │  Tool result injected → LLM continues      │
     └────────────────────────────────────────────┘
     │
     ▼
Structured final report           ← parsed from last LLM response
     │
     ▼
Saved to Incident (7 L1 columns)
```

**LLM provider priority:** Claude API (`claude-haiku-4-5-20251001`) if `ANTHROPIC_API_KEY` is set; falls back to Ollama if Claude is unavailable.

### Structured L1 Report

Every incident analysed by the agentic loop receives a structured report with the following fields:

| Field | Type | Description |
|---|---|---|
| `l1_threat_type` | string | Threat classification (e.g. `brute_force`, `ransomware`, `credential_dumping`) |
| `l1_kill_chain_phase` | string | MITRE ATT&CK kill-chain phase |
| `l1_affected_assets` | list | IP addresses, usernames, hostnames involved |
| `l1_indicators` | list | Evidence points that support the verdict |
| `l1_immediate_actions` | list | Prioritised response steps for the responder |
| `l1_escalate_to_l2` | boolean | True if L2/IR team should be engaged |
| `l1_summary` | text | One-paragraph narrative of the incident |

The verdict (`threat` / `false_positive` / `benign`), confidence score (0–100), and reasoning are also stored in existing `analysis_*` columns.

### Investigation Templates — The Knowledge DB Advantage

The **`investigation_template`** table in `cyguru_knowledge` is the core of the system's institutional memory. Each row is a per-rule-group investigation framework that tells the AI *how* to think about a specific attack class:

| Field | Purpose |
|---|---|
| `rule_group` | Wazuh rule group this template applies to (e.g. `authentication`, `ransomware`) |
| `display_name` | Human-readable name |
| `threat_description` | What this attack class looks like and why it matters |
| `kill_chain_phase` | Expected MITRE phase for this attack |
| `investigation_questions` | JSON list of ≥4 questions the AI must answer before closing |
| `threat_indicators` | JSON list of ≥3 evidence patterns that point toward a real attack |
| `benign_indicators` | JSON list of ≥2 patterns that point toward a false positive |
| `required_tool_calls` | JSON list of tools the AI must invoke for this rule group |
| `threat_types` | JSON list of valid threat type labels |
| `escalation_criteria` | Prose rule describing when to set `escalate_to_l2 = true` |

**20 templates ship out of the box** covering every major attack category:

| Rule Group | Threat Description |
|---|---|
| `authentication` | SSH / PAM brute force and credential stuffing |
| `malware` | Malware execution and process injection |
| `syscheck` | File Integrity Monitoring — tampering with system binaries |
| `rootcheck` | Rootkit and kernel-level persistence detection |
| `sudo` | Privilege escalation via sudo abuse |
| `win_malware` | Windows malware — ransomware, Mimikatz, LOLBins |
| `attack` | Generic Wazuh attack rule alerts |
| `firewall` | Firewall policy violations and port scans |
| `syslog` | Anomalous syslog patterns — cron jobs, kernel messages |
| `vulnerability` | CVE detections with CVSS-based severity |
| `policy_monitoring` | CIS benchmark / SCA policy violations |
| `windows` | Windows event log anomalies |
| `active_directory` | AD attacks — Kerberoasting, DCSync, Golden Ticket |
| `credential_access` | LSASS dumps, SAM database theft, pass-the-hash |
| `lateral_movement` | SMB, RDP, PsExec, WMI lateral movement |
| `persistence` | Scheduled tasks, registry run keys, startup scripts |
| `exfiltration` | Large outbound transfers, DNS tunnelling, staging |
| `ransomware` | Mass file encryption, shadow copy deletion |
| `recon` | Internal network scans, LDAP enumeration |
| `docker` | Container escapes, privileged containers, image tampering |

Templates are seeded automatically on startup (idempotent — safe to restart multiple workers simultaneously). The table is append-only during normal operation; new templates can be added to `seed_investigation_templates.py` and will be picked up on the next container restart.

### Template Matching

When an alert arrives, `incident_service` loads all templates into an in-memory dict keyed by `rule_group`. The alert's `rule.groups` list is iterated in order and the first matching template wins. If no template matches, the AI still runs — it just operates without the structured investigation framework (generic prompting).

```python
# first match in alert's rule.groups wins
matched_template = None
for grp in alert_rule_groups:
    if grp in template_map:
        matched_template = template_map[grp]
        break
```

### Test Coverage

The L1 analysis system ships with comprehensive test coverage across three test files:

**`tests/test_agentic_analysis.py`** — 25 unit tests (no LLM or DB calls):
- Prompt building with and without investigation templates
- Final report parsing: JSON code blocks, bare JSON, multiline JSON, multiple blocks, invalid verdicts
- Tool call extraction from LLM responses
- Report normalisation: missing fields, type coercion, verdict validation, summary fallback

**`tests/test_investigation_templates.py`** — 30+ integration tests (real Postgres via testcontainers):
- All 20 expected rule groups are seeded
- No duplicate slugs
- Required fields present and non-empty
- All JSON fields parse without error
- Minimum content requirements (≥4 questions, ≥3 threat indicators, ≥2 benign indicators)
- Kill chain phases are valid MITRE ATT&CK values
- Seed idempotency (calling twice produces no duplicates)
- Template matching logic
- Specific content assertions: ransomware → `impact` phase; credential_access → mentions LSASS; docker → mentions privileged containers

**`tests/test_incidents.py`** — extended with 9 L1 field tests:
- All 7 L1 fields present in `GET /incidents/{id}` response
- L1 fields present in `GET /incidents` list response
- Null-safe for legacy incidents without L1 data
- `l1_escalate_to_l2` is a boolean (not string/int)
- JSON list fields deserialise to `list[str]`
- Full roundtrip: seed L1 data → retrieve via API → verify every field

```bash
# Run all L1 tests
docker compose run --rm backend sh -c \
  "pip install -q -r requirements-test.txt && \
   python -m pytest tests/test_agentic_analysis.py \
                    tests/test_investigation_templates.py \
                    tests/test_incidents.py -v"
```

---

## Quick Start

### Prerequisites

- Docker Desktop 4.x+ (or Docker Engine + Compose plugin)
- 8 GB RAM minimum (16 GB recommended with Wazuh bundle)
- Ports 80, 443 available on the host

### 1 — Clone and configure

```bash
git clone <repo-url> cyguru2
cd cyguru2
cp .env.example .env   # then edit .env — see Configuration section below
```

### 2a — Start without Wazuh (connect to an existing Wazuh deployment)

```bash
docker compose up -d
```

### 2b — Start with the bundled Wazuh stack

```bash
# Generate SSL certificates (run once)
docker compose -f wazuh/generate-certs.yml run --rm generator

# Start everything
docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up -d
```

### 3 — Access

| URL | Service |
|---|---|
| `http://localhost` | Cyguru dashboard |
| `https://localhost:5601` | Wazuh Dashboard (bundled stack only) |
| `http://localhost:8025` | Mailpit (dev email UI) |
| `http://localhost:11434` | Ollama API |

Default super admin credentials are set via `SUPER_ADMIN_EMAIL` / `SUPER_ADMIN_PASSWORD` in `.env`.

---

## Configuration

Copy `.env.example` to `.env` and fill in every value. Required fields are marked **required**.

### Database

```env
POSTGRES_DB=cyguru               # Database name
POSTGRES_USER=cyguru             # Database user
POSTGRES_PASSWORD=<strong-password>   # REQUIRED — no default in production
DATABASE_URL=postgresql+asyncpg://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB}
KNOWLEDGE_DATABASE_URL=postgresql+asyncpg://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/cyguru_knowledge
```

### Redis

```env
REDIS_PASSWORD=<strong-password>      # REQUIRED
REDIS_URL=redis://:${REDIS_PASSWORD}@redis:6379/0
```

### JWT / Auth

```env
JWT_SECRET_KEY=<64-char-hex>          # REQUIRED — generate: openssl rand -hex 32
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440      # 24 hours
REFRESH_TOKEN_EXPIRE_DAYS=7
```

### First-run Super Admin

```env
SUPER_ADMIN_EMAIL=admin@yourcompany.com   # REQUIRED
SUPER_ADMIN_PASSWORD=<strong-password>    # REQUIRED
SUPER_ADMIN_FULL_NAME=Cyguru Admin
```

### Alert Analysis

```env
ANALYSIS_MODE=EXCEL_LLM_FALLBACK   # EXCEL_ONLY | EXCEL_LLM_FALLBACK | LLM_ONLY
```

### LLM — Ollama (default, local)

```env
OLLAMA_URL=http://ollama:11434
OLLAMA_MODEL=llama3.2:3b
```

Pull the model after first start:
```bash
docker compose exec ollama ollama pull llama3.2:3b
```

### LLM — Claude API (optional, overrides Ollama)

```env
ANTHROPIC_API_KEY=sk-ant-...   # If set, Claude is used instead of Ollama
```

Recommended model: `claude-haiku-4-5-20251001` for cost-efficient triage.

### SMTP

For production, replace Mailpit with a real relay:

```env
SMTP_HOST=smtp.sendgrid.net
SMTP_PORT=587
SMTP_USERNAME=apikey
SMTP_PASSWORD=<sendgrid-api-key>
SMTP_SENDER=alerts@yourcompany.com
SMTP_TLS=true
```

### Wazuh Connection

If using an **existing** Wazuh deployment (not the bundled stack), set:

```env
WAZUH_MANAGER_INTERNAL_IP=<wazuh-host>
WAZUH_MANAGER_EXTERNAL_IP=<wazuh-public-ip>   # optional
WAZUH_OPENSEARCH_IP=<opensearch-host>
WAZUH_API_PORT=55000
WAZUH_OPENSEARCH_PORT=9200
WAZUH_API_USERNAME=wazuh-wui
WAZUH_API_PASSWORD=<wazuh-api-password>
WAZUH_OPENSEARCH_USERNAME=admin
WAZUH_OPENSEARCH_PASSWORD=<opensearch-password>
```

If using the **bundled** Wazuh stack, the internal hostnames (`wazuh-manager`, `wazuh-indexer`) are pre-wired — just set the passwords.

### Cyguru Cloud API

Provides shared CVE, SCA, playbook, and triage knowledge. Obtain an API token from `cyguru-api.savvel.com` and set:

```env
CLOUD_API_URL=https://cyguru-api.savvel.com
CLOUD_API_KEY=cyguru_<your-token>
```

If not set, cyguru2 falls back to its local knowledge database.

### Scheduler Intervals (seconds)

```env
ALERT_BOT_INTERVAL_SECONDS=60
INCIDENT_SYNC_INTERVAL_SECONDS=60
DELETE_NON_MATCHED_AGENTS_INTERVAL_SECONDS=30
CHECK_EXPIRED_BLACKLISTS_INTERVAL_SECONDS=400
CHECK_DISCONNECTED_NEVER_INTERVAL_SECONDS=86400
```

### Automated Backups

```env
BACKUP_ENABLED=false       # Set to true to enable daily pg_dump at 02:00 UTC
BACKUP_KEEP_DAYS=30        # Backups older than this are deleted automatically
```

Backups land in `./backups/` on the host.

---

## Enrolling Wazuh Agents

After the Wazuh manager is running, enroll agents using the standard Wazuh agent installer:

```bash
# On the agent host (Linux)
curl -so wazuh-agent.deb https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.9.0-1_amd64.deb
WAZUH_MANAGER=<your-manager-ip> WAZUH_AGENT_NAME=<hostname> dpkg -i ./wazuh-agent.deb
systemctl enable --now wazuh-agent
```

Agents appear in the **Agents** page of the Cyguru dashboard once they connect.

---

## Dashboard Pages

The dashboard is organized into five sidebar sections. All chart components use **recharts**; all alert detail views use the shared **AlertDrawer** (600 px right-side slide-over backed by a live OpenSearch document fetch).

---

### Overview

**Dashboard** (`/overview`)
Landing page and health summary. KPI cards for Organizations, Users, and Monitored Agents. When Wazuh is connected, shows last-24 h alert severity counts (Critical / High / Medium / Low), each linking to the relevant operational page. Quick nav cards to Security Events, Incidents, and Vulnerabilities. If Wazuh is not yet connected, shows an empty state with a "Connect Wazuh" button.

**Security Analytics** (`/security-analytics`)
Deep metrics dashboard. Time range: preset buttons (1 h / 6 h / 24 h / 7 d / 30 d) plus a custom hours input. Five KPI cards (Total, Critical, High, Medium, Low). Full-width gradient area chart of alert volume over time. Severity donut. Horizontal bar charts for top rule groups, top agents, and top rule descriptions. All data from `/wazuh/alerts/stats?time_range=X`.

**Threat Intelligence** (`/threat-intelligence`)
Threat correlation and pattern view. Same time range presets. Stacked area chart timeline (Critical / High / Medium / Low bands). Three-column grid: top source IPs (red bars), top MITRE technique IDs (purple bars), top targeted agents (yellow bars). MITRE radar chart + severity donut. Each panel has a **Pin** button — pinned state saved to `localStorage` and rendered in a separate section at the top. Search bar filters all three lists client-side. Data from `/wazuh/threat-intel?time_range=X`.

---

### Security Operations

**Threat Detection** (`/threat-detection`)
Alert blacklist manager. Suppress noisy / false-positive Wazuh alerts by rule ID. Each entry records a reason, an optional expiry date, and a status indicator. Expired entries are highlighted. The `check_expired_blacklists` scheduler job cleans these up automatically.

**Incidents & Alerts** (`/incidents`)
AI-triaged incident queue. Severity donut + status bar chart (open / investigating / resolved / false_positive). Time lookback filter (1 h → All). Paginated table (50 per page) with severity badge, title, category, agent, MITRE IDs, and timestamp. Click any row to expand inline: AI verdict, confidence score, reasoning, analysis steps, analyst notes (editable), and a **View Raw Alert** button that opens the **AlertDrawer** with the full OpenSearch document.

**Alert Management** (`/alert-management`)
Raw alert browser with full filtering. Top rule groups bar chart + severity donut computed from the current page. Twenty-four rule-group chip filters (authentication, sudo, sshd, web, FIM, SCA, Suricata, MS Defender, PowerShell, etc.). Severity, free-text search, time range, and agent filters. Paginated — click any row to open the **AlertDrawer**.

**Security Events** (`/events`)
General-purpose real-time event stream. Severity bar chart (Critical / High / Medium / Low). Time range, severity filter, free-text search. Paginated alert table. Click any row → **AlertDrawer**.

**Network Monitoring** (`/network`)
Network-focused alert view filtered to firewall, web, IDS, Suricata, Snort, Apache, Nginx, squid, and syslog rule groups. Severity donut + category bar + top agents bar + volume area chart. Table shows Src IP and Dst IP columns (extracted from alert data fields). Time range selector. Click any row → **AlertDrawer**.

**Endpoint Security** (`/endpoints`)
Wazuh agent health dashboard. Status donut (active / disconnected / pending / never_connected), OS platform bar chart, agent version bar chart. Auto-fill card grid — each card shows status icon, last keepalive, OS, and IP. Click a card to expand an inline detail panel with groups, manager, node, and architecture. Free-text search and status filter.

**Vulnerability Management** (`/vulnerabilities`)
CVE tracking per agent. Left panel: agent list with Critical / High / Medium / Low pill counts. Click an agent to load its CVEs on the right. Each CVE shows ID, severity badge, package name/version, CVSS score, description, and NVD link. AI-enriched entries add a curated title, "why it matters," and remediation steps. Defaults to showing Critical + High only.

**Attack Surface** (`/attack-surface`)
Configuration and file integrity change tracking. Covers rule groups: syscheck, rootcheck, SCA, policy_monitoring, FIM. Category bar chart + severity donut + top agents bar. Time range selector. Table has a File/Path column and a colored category chip per row (rootcheck = red, syscheck/FIM = orange, SCA = yellow). Click any row → **AlertDrawer**.

**Policies & Compliance** (`/compliance`)
SCA (Security Configuration Assessment) dashboard. Five KPI cards (Policies Scanned, Avg Score, Failed Checks, Critical Issues, High Issues). Policy scores bar chart + severity donut + category horizontal bar. Policy cards with animated progress bars. Expandable failed checks table with enriched descriptions, remediation steps, and compliance framework tags (PCI-DSS, HIPAA, NIST-800-53, CIS). **View Related Alerts in OpenSearch** button fetches matching SCA alerts for the selected check; each result opens the **AlertDrawer**.

---

### Platform Management

**Organizations** (`/organizations`) — SUPER_ADMIN only
Multi-tenant management. Lists all organizations with status, slug, and linked Wazuh manager. Expandable rows show manager IPs/ports. Create org modal + create/edit Wazuh manager modal (internal IP, external IP, OpenSearch IP, API port, credentials). Full CRUD.

**Users & Teams** (`/users`)
User roster — SUPER_ADMIN sees all orgs, everyone else sees their own org. Role-coloured badges (Super Admin = purple, Admin = red, Analyst = blue, Viewer = gray). Create user (email, full name, password, role, org), toggle active/inactive, delete with confirmation. MFA enabled indicator per user.

**Agent Management** (`/agent-management`)
Wazuh agent enrollment wizard. Shows manager connection details. OS selector (Debian/Ubuntu, RHEL/CentOS, Windows, macOS). Generates the exact install command for the chosen OS with manager IP/port pre-filled. One-click copy.

**Assets & Infrastructure** (`/assets`)
Per-agent inventory viewer. Agent selector, then three tabs — **Hardware** (CPU, RAM, board), **Packages** (searchable paginated installed packages list), **Ports** (open ports with process and state).

**Integrations** (`/integrations`)
Email relay setup. Supported: Resend, Brevo, SendGrid, Mailgun, raw SMTP. Each card shows free-tier limits, fields for credentials and sender address, and a test email button with live result. Coming-soon cards for Slack, PagerDuty, Jira, Webhooks, and Microsoft Teams.

**Roles & Permissions** (`/roles`)
Read-only role reference. Four cards — Super Admin, Org Admin, Org Analyst, Org Viewer — each showing the permission list and a live user count pulled from `/admin/role-stats`.

---

### Intelligence

**Alert Rules** (`/rules`)
Wazuh rule browser (500 per page). Filter by severity, rule group, enabled/disabled status, and free-text. Expandable rows show rule level, groups, source file, MITRE ATT&CK IDs/tactics/techniques, and compliance mappings (PCI-DSS, GDPR, HIPAA, NIST-800-53).

**MITRE ATT&CK** (`/mitre`)
Full MITRE framework explorer with five tabs: **Tactics** (all 14 with technique counts), **Techniques** (searchable, filterable by tactic, expandable with sub-techniques and detection hints), **Groups** (threat actor groups with aliases), **Software** (malware/tools), **Mitigations**. Each tactic has a unique color.

**AI Analyst** (`/ai-analyst`)
Conversational security assistant backed by Ollama or Claude (whichever is configured). Streaming chat. Quick-prompt chips for common queries. Markdown rendering. Conversation history in-session, clear button. Status card shows provider, model, and connectivity.

---

### System

**Scheduler** (`/scheduler`)
APScheduler job management. Lists all 6 background jobs (alert_bot, incident_sync, delete_non_matched_agents, check_expired_blacklists, check_disconnected_never, automated_backup) with name, interval (formatted as X h Y m), next run time, and active/paused status badge. Click the interval to edit it inline. Auto-refreshes every 10 seconds.

**Audit Logs** (`/audit-logs`)
Full admin action log. Every sensitive action recorded with actor email, role, action type, resource type, resource ID, detail, and timestamp. Filter by action type and resource type. Color-coded action badges. Paginated.

**Email & Notifications** (`/notifications`)
Email system status and inbox. Shows whether running in Mailpit (dev capture) or real relay mode, with host/port/TLS/sender config. Inbox lists all sent emails — click to preview HTML or plain-text body. Send a test email from the UI.

**Caching** (`/redis`)
Redis operations dashboard. Health stats: version, uptime, connected clients, memory usage vs peak, hit rate %, total keys, ops/sec, expired/evicted keys. Key browser with search and type filter. Click any key to inspect the full value. Delete individual keys with confirmation.

**Settings** (`/settings`)
Personal account settings. Edit display name, change password, enable/disable MFA (QR code TOTP flow), and pick an accent color (8 options: Blue, Indigo, Violet, Rose, Orange, Amber, Emerald, Cyan) — persisted to `localStorage` and applied globally across the sidebar.

---

### AlertDrawer (shared component)

A 600 px right-side slide-over present on Incidents, Alert Management, Security Events, Network Monitoring, Attack Surface, and Policies & Compliance. Fetches the full raw OpenSearch document for any alert via `GET /wazuh/alerts/{alert_id}` and renders a quick-fields grid (timestamp, index, alert ID, location) plus an interactive JSON tree where every node can be expanded or collapsed.

---

## Roles

| Role | Permissions |
|---|---|
| `SUPER_ADMIN` | Full access — all orgs, platform config, user management |
| `ORG_ADMIN` | Full access within their organization |
| `ORG_ANALYST` | Read access + incident triage, alert blacklisting |
| `ORG_VIEWER` | Read-only |

---

## Production Deployment Checklist

- [ ] Change all default passwords in `.env` (`POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `SUPER_ADMIN_PASSWORD`, Wazuh passwords)
- [ ] Generate a strong `JWT_SECRET_KEY`: `openssl rand -hex 32`
- [ ] Generate an `INTERNAL_API_KEY`: `openssl rand -hex 32`
- [ ] Replace Mailpit with a real SMTP relay
- [ ] Set `CLOUD_API_KEY` to your Cyguru Cloud API token
- [ ] Configure valid TLS certificates in `./nginx/certs/`
- [ ] Set `ANALYSIS_MODE` to your preferred mode (start with `EXCEL_LLM_FALLBACK`)
- [ ] Pull an Ollama model or set `ANTHROPIC_API_KEY` for AI triage
- [ ] Set `BACKUP_ENABLED=true` and confirm `./backups/` is on persistent storage
- [ ] Remove or restrict the `mailpit` service port (8025) from public access
- [ ] Review `nginx/nginx.conf` for your domain and SSL configuration

---

## Development

```bash
# Start everything
docker compose up -d

# View logs
docker compose logs -f backend
docker compose logs -f scheduler

# Rebuild a single service after code changes
docker compose build backend && docker compose up -d backend

# Run integration tests (requires Python + httpx + paramiko installed locally)
python test_full.py
```

### Project Structure

```
cyguru2/
├── backend/          FastAPI backend — models, routers, services
│   └── app/
│       ├── models/   SQLAlchemy ORM models
│       ├── routers/  API route handlers
│       ├── services/ Business logic (incident_service, cloud_client, …)
│       └── data/     Excel knowledge files (local fallback)
├── frontend/         Next.js 15 App Router dashboard
│   └── src/app/
│       └── (dashboard)/  All dashboard pages
├── scheduler/        APScheduler background jobs
│   └── app/jobs/     alert_bot, incident_sync, agents, backup, …
├── caching/          Redis-backed caching service
├── nginx/            Reverse proxy config + TLS certs
├── wazuh/            Bundled Wazuh stack config and cert generator
├── backups/          pg_dump backups (auto-created)
├── docker-compose.yml
├── docker-compose.wazuh.yml
└── .env              Local config (never commit this file)
```

---

## Cyguru Cloud API

The cloud API at `cyguru-api.savvel.com` is a separate service that provides shared security knowledge to all cyguru2 deployments.

### Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/v1/status` | Service health + record counts |
| `GET` | `/v1/cve/{cve_id}` | CVE lookup by ID |
| `POST` | `/v1/cve/batch` | Batch CVE lookup |
| `GET` | `/v1/sca/check?title=…` | SCA check guidance |
| `POST` | `/v1/sca/batch` | Batch SCA lookup |
| `GET` | `/v1/playbook/{rule_id}` | Response playbook by Wazuh rule ID |
| `POST` | `/v1/playbook/batch` | Batch playbook lookup |
| `GET` | `/v1/triage/{rule_id}` | Triage config by rule ID |
| `POST` | `/v1/triage/batch` | Batch triage config lookup |

All endpoints require `Authorization: Bearer <token>`.

### Knowledge Base (current)

| Dataset | Records |
|---|---|
| CVE definitions | 88 |
| SCA check definitions | 1,681 |
| Response playbooks | 123 |
| Triage configs | 123 |

---

## License

Proprietary — Cyguru / Savvel. All rights reserved.
