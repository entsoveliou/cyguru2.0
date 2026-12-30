# Wazuh Infrastructure Setup Guide

This guide walks through deploying a fresh Wazuh 4.9.0 stack and connecting it to Cyguru 2.0.

---

## Overview

Wazuh is the SIEM/EDR engine that Cyguru sits on top of. Cyguru does NOT replace Wazuh — it consumes alerts from Wazuh's OpenSearch index, runs AI triage, and surfaces actionable incidents in its own UI.

```
  Agents (Linux/Windows/macOS)
        │  events (port 1514/1515)
        ▼
  Wazuh Manager ──────────────────── Wazuh Indexer (OpenSearch)
        │                                      ▲
        │                                      │ alert index query
        └───── Cyguru Scheduler ───────────────┘
                 (every 60 s)
```

---

## Option A — Use the Bundled Wazuh Stack (Recommended for new deployments)

The repo ships `docker-compose.wazuh.yml` that adds four services to the main cyguru2 stack:

| Service | Purpose |
|---|---|
| `wazuh-manager` | SIEM engine — receives agent events, runs rules |
| `wazuh-indexer` | OpenSearch — stores and indexes alerts |
| `wazuh-dashboard` | Wazuh web UI (HTTPS on port 5601) |
| `wazuh-alert-bridge` | Python service that syncs alert log files into the indexer |

### Step 1 — Prerequisites

- Docker Desktop 4.x+ (or Docker Engine + Compose plugin on Linux)
- **16 GB RAM minimum** — Wazuh Indexer (OpenSearch) is memory-hungry; set at least 1 GB JVM heap (`-Xms1g -Xmx1g` is already configured)
- Ports **1514**, **1515**, **5601**, **9200**, **55000** available on the host

### Step 2 — Configure `.env`

Copy `.env.example` to `.env` (if not done already) and set the Wazuh section:

```env
# Wazuh API (REST)
WAZUH_API_USERNAME=wazuh-wui
WAZUH_API_PASSWORD=WazuhApi@2024!        # change this

# OpenSearch
WAZUH_OPENSEARCH_USERNAME=admin
WAZUH_OPENSEARCH_PASSWORD=WazuhOs@2024!  # change this

# Wazuh Manager (used by Cyguru's scheduler)
WAZUH_MANAGER_INTERNAL_IP=wazuh-manager  # Docker service name — do not change for bundled stack
WAZUH_MANAGER_EXTERNAL_IP=              # leave blank for local/bundled
WAZUH_OPENSEARCH_IP=wazuh-indexer        # Docker service name — do not change
WAZUH_API_PORT=55000
WAZUH_OPENSEARCH_PORT=9200
```

### Step 3 — Generate SSL Certificates (run once)

Wazuh requires mutual TLS between its components. Generate the certificate bundle with:

```bash
docker compose -f wazuh/generate-certs.yml run --rm generator
```

This creates files under `wazuh/config/wazuh_indexer_ssl_certs/`. They are gitignored and must be regenerated on each fresh clone.

**What gets created:**

| File | Used by |
|---|---|
| `root-ca.pem` / `root-ca-key.pem` | Certificate authority |
| `wazuh-indexer.pem` / `-key.pem` | OpenSearch node TLS |
| `wazuh-manager.pem` / `-key.pem` | Filebeat (manager → indexer) |
| `wazuh-dashboard.pem` / `-key.pem` | Dashboard HTTPS |
| `admin.pem` / `admin-key.pem` | OpenSearch admin client |

### Step 4 — Start the Full Stack

```bash
docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up -d
```

Or use the Makefile shortcut:

```bash
make up-wazuh
```

### Step 5 — Verify All Services Are Healthy

```bash
docker compose -f docker-compose.yml -f docker-compose.wazuh.yml ps
```

Expected state — all services `Up` or `healthy`:

```
NAME                      STATUS
cyguru2-backend-1         Up (healthy)
cyguru2-frontend-1        Up
cyguru2-scheduler-1       Up
cyguru2-caching-1         Up
cyguru2-postgres-1        Up (healthy)
cyguru2-redis-1           Up
cyguru2-nginx-1           Up
cyguru2-wazuh-manager-1   Up
cyguru2-wazuh-indexer-1   Up
cyguru2-wazuh-dashboard-1 Up
cyguru2-wazuh-alert-bridge-1 Up
```

The Wazuh Indexer takes ~60–90 seconds to initialize on first boot. If the dashboard shows "unable to connect to Wazuh API", wait 2 minutes and refresh.

### Step 6 — Access Wazuh

| URL | Credentials |
|---|---|
| `https://localhost:5601` | `admin` / `<WAZUH_OPENSEARCH_PASSWORD>` |
| `https://localhost:55000` (REST API) | `wazuh-wui` / `<WAZUH_API_PASSWORD>` |

> **Browser TLS warning** — the dashboard uses a self-signed certificate. Click "Advanced → Proceed" to continue in development.

---

## Option B — Connect to an Existing Wazuh Deployment

If you already have Wazuh running (on-premises or in another Docker stack), skip the bundled stack and point Cyguru at it.

### Step 1 — Collect Wazuh Connection Details

You need:
- Wazuh Manager IP (or hostname reachable from the Cyguru Docker network)
- OpenSearch/Indexer IP
- Wazuh REST API credentials (`wazuh-wui` user)
- OpenSearch credentials (`admin` user)

### Step 2 — Set `.env`

```env
WAZUH_MANAGER_INTERNAL_IP=192.168.1.100   # Wazuh Manager host IP
WAZUH_MANAGER_EXTERNAL_IP=203.0.113.10    # Public IP (optional)
WAZUH_OPENSEARCH_IP=192.168.1.101         # OpenSearch host IP
WAZUH_API_PORT=55000
WAZUH_OPENSEARCH_PORT=9200
WAZUH_API_USERNAME=wazuh-wui
WAZUH_API_PASSWORD=<your-wazuh-api-password>
WAZUH_OPENSEARCH_USERNAME=admin
WAZUH_OPENSEARCH_PASSWORD=<your-opensearch-password>
```

### Step 3 — Start Cyguru Without the Wazuh Bundle

```bash
docker compose up -d
```

Cyguru will reach out to your existing Wazuh deployment over the network.

---

## Enrolling Agents

### Linux Agent

```bash
# Download and install the Wazuh agent (replace <MANAGER_IP> with your host's IP)
curl -so wazuh-agent.deb \
  https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.9.0-1_amd64.deb

WAZUH_MANAGER=<MANAGER_IP> \
WAZUH_AGENT_NAME=$(hostname) \
dpkg -i ./wazuh-agent.deb

systemctl enable --now wazuh-agent
```

### Windows Agent (PowerShell, run as Administrator)

```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.0-1.msi" `
  -OutFile "$env:TEMP\wazuh-agent.msi"

msiexec /i "$env:TEMP\wazuh-agent.msi" /q `
  WAZUH_MANAGER="<MANAGER_IP>" `
  WAZUH_AGENT_NAME="$env:COMPUTERNAME"

Start-Service WazuhSvc
Set-Service WazuhSvc -StartupType Automatic
```

### macOS Agent

```bash
curl -so wazuh-agent.pkg \
  https://packages.wazuh.com/4.x/macos/wazuh-agent-4.9.0-1.intel64.pkg

launchctl setenv WAZUH_MANAGER "<MANAGER_IP>"
launchctl setenv WAZUH_AGENT_NAME "$(hostname)"
installer -pkg ./wazuh-agent.pkg -target /

/Library/Ossec/bin/wazuh-control start
```

After enrollment, the agent appears in the **Agents** page of the Cyguru dashboard within ~60 seconds (one scheduler cycle).

---

## Connecting Cyguru to Wazuh — How It Works

### Alert Ingestion (alert_bot job)

The scheduler's `alert_bot` job runs every 60 seconds. It:
1. Fetches all active Wazuh managers from the Cyguru database
2. For each manager, opens an OpenSearch connection
3. Queries the `wazuh-alerts-*` index for alerts matching known rule IDs (from `important_rules.py`)
4. Groups alerts by agent + rule and fires email notifications

**OpenSearch query pattern:**
```python
# Simplified — see scheduler/app/jobs/alert_bot.py
{
    "query": {
        "bool": {
            "must": [
                {"terms": {"rule.id": IMPORTANT_RULE_IDS}},
                {"range": {"timestamp": {"gte": "now-1m"}}}
            ]
        }
    }
}
```

### Incident Sync (incident_sync job)

Runs every 60 seconds. Calls `POST /api/v1/internal/incidents/sync` on the backend, which:
1. Fetches recent alerts via the Wazuh REST API (`GET /security/events`)
2. Groups by rule ID
3. Looks up triage config from the Cloud API (or local fallback)
4. For high-confidence known rules (`bypass_llm=True`): auto-classifies without LLM
5. For everything else: sends to Ollama (or Claude) for AI triage
6. Creates or updates incidents in the Cyguru database

### Wazuh API Authentication

Cyguru authenticates to the Wazuh REST API with JWT:
```
POST https://<manager>:55000/security/user/authenticate
→ Authorization: Bearer <token>
GET  https://<manager>:55000/security/events
```

Credentials come from `WAZUH_API_USERNAME` / `WAZUH_API_PASSWORD` in `.env`.

---

## Troubleshooting

### Wazuh Indexer won't start

```bash
docker compose logs wazuh-indexer
```

Common causes:
- **Low virtual memory**: Run `sysctl -w vm.max_map_count=262144` on the Docker host (Linux). On Docker Desktop for Mac/Windows, this is set automatically.
- **Missing SSL certs**: Re-run `docker compose -f wazuh/generate-certs.yml run --rm generator`

### Agents not appearing in Cyguru

1. Confirm the agent is connected: check Wazuh Dashboard → Agents
2. Confirm `WAZUH_MANAGER_INTERNAL_IP` and `WAZUH_OPENSEARCH_IP` are correct in `.env`
3. Check scheduler logs: `docker compose logs scheduler`

### "Connection refused" to OpenSearch from Cyguru

- Confirm `wazuh-indexer` is healthy: `docker compose ps`
- Confirm `WAZUH_OPENSEARCH_PORT=9200` (not 9300 — that is the transport port)
- If using external Wazuh: ensure the OpenSearch host allows connections from the Cyguru host's IP

### OpenSearch authentication failure

- Verify `WAZUH_OPENSEARCH_PASSWORD` matches the `admin` user password configured in `wazuh/config/wazuh_indexer/internal_users.yml`
- After changing the password, restart: `docker compose restart wazuh-indexer`

### Cyguru scheduler keeps logging "dict has no attribute"

This was a resolved bug — ensure you're on `main` or later. The fix is in `scheduler/app/jobs/agents.py` and `alert_bot.py`.

---

## Production Hardening

- [ ] Change ALL default passwords in `.env` — the defaults in this file are for development only
- [ ] Generate fresh SSL certificates for each deployment (do not reuse certs across environments)
- [ ] Do not expose ports 9200 (OpenSearch) or 55000 (Wazuh API) to the public internet — use firewall rules or a VPN
- [ ] Store `wazuh/config/wazuh_indexer_ssl_certs/` on encrypted storage
- [ ] Configure Wazuh file integrity monitoring (FIM) rules appropriate for your environment
- [ ] Set `BACKUP_ENABLED=true` in `.env` to enable automated daily database backups

---

## Reference: Standalone Wazuh compose (no Cyguru)

If you need to run Wazuh on its own server and connect Cyguru remotely, extract the services from `docker-compose.wazuh.yml` into a standalone file:

```bash
# On the Wazuh server
git clone https://github.com/entsoveliou/cyguru2.0.git cyguru2
cd cyguru2

# Generate certs
docker compose -f wazuh/generate-certs.yml run --rm generator

# Start only Wazuh services (no Cyguru)
docker compose -f docker-compose.wazuh.yml up -d
```

Then set the Wazuh server's IP in `.env` on the Cyguru server and start Cyguru normally with `docker compose up -d`.
