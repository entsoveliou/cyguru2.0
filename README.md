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

| Page | Description |
|---|---|
| Overview | Live summary — open incidents, agent status, alert volume |
| Incidents | AI-triaged incident list with playbook steps and analyst workflow |
| Alert Management | Raw Wazuh alerts with filtering and blacklisting |
| Agents / Agent Management | Enrolled endpoint status and health |
| AI Analyst | Chat interface for ad-hoc security questions (uses Ollama or Claude) |
| Threat Detection | Rule-based detection configuration |
| MITRE ATT&CK | Alert mapping to MITRE tactics and techniques |
| Vulnerabilities | CVE tracking across your environment |
| Security Analytics | Trend charts and event statistics |
| Threat Intelligence | External IoC and threat feed management |
| Compliance | Compliance check results (CIS, PCI-DSS, etc.) |
| Organizations | Multi-tenant org management (SUPER_ADMIN only) |
| Users / Roles | User management and RBAC |
| Integrations | External tool connections |
| Scheduler | Background job status and manual trigger |
| Audit Logs | Full admin action log |
| Settings | Global platform configuration |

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
