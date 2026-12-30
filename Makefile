# Cyguru 2.0 — Project Makefile
# Run any command with: make <target>

.PHONY: help up down restart logs test test-backend test-caching test-scheduler \
        backup restore export migrate health install-deps

# ── Default ───────────────────────────────────────────────────────────────────
help:
	@echo ""
	@echo "  Cyguru 2.0 — Available Commands"
	@echo "  ================================"
	@echo ""
	@echo "  Development:"
	@echo "    make up              Start all services"
	@echo "    make up-wazuh        Start all services including Wazuh"
	@echo "    make wazuh-setup     Generate certs + start Wazuh (first time)"
	@echo "    make wazuh-certs     Regenerate Wazuh SSL certificates"
	@echo "    make down            Stop all services"
	@echo "    make restart         Restart all services"
	@echo "    make logs            Tail all service logs"
	@echo "    make health          Run full health check"
	@echo ""
	@echo "  Testing:"
	@echo "    make test            Run ALL integration tests"
	@echo "    make test-backend    Run backend tests only"
	@echo "    make test-caching    Run caching service tests only"
	@echo "    make test-scheduler  Run scheduler tests only"
	@echo ""
	@echo "  Database:"
	@echo "    make migrate         Apply pending Alembic migrations"
	@echo "    make backup          Create a timestamped database backup"
	@echo "    make restore FILE=<path>  Restore from a backup file"
	@echo "    make export          Export full DB for server transfer"
	@echo ""
	@echo "  Setup:"
	@echo "    make install-deps    Install test dependencies for all services"
	@echo ""

# ── Compose ───────────────────────────────────────────────────────────────────
up:
	docker compose up -d
	@echo "Services started. Run 'make health' to verify."

up-wazuh:
	docker compose -f docker-compose.yml -f docker-compose.wazuh.yml up -d

wazuh-certs:
	@echo "Generating Wazuh SSL certificates (one-time)..."
	cd wazuh && docker compose -f generate-certs.yml run --rm generator
	@echo "Certificates written to wazuh/config/wazuh_indexer_ssl_certs/"

wazuh-setup: wazuh-certs up-wazuh
	@echo "Waiting 60s for indexer to start..."
	@sleep 60
	@$(MAKE) wazuh-securityadmin
	@echo ""
	@echo "  Wazuh is ready."
	@echo "  Dashboard:  https://localhost:5601"
	@echo "  Login:      admin / WazuhOs@2024!"
	@echo "  Wazuh API:  https://localhost:55000  (wazuh-wui / WazuhApi@2024!)"
	@echo ""
	@echo "  Next: register the manager in Cyguru at /organizations"

wazuh-securityadmin:
	@echo "Bootstrapping OpenSearch security index..."
	docker exec cyguru2-wazuh-indexer-1 bash -c \
		"export JAVA_HOME=/usr/share/wazuh-indexer/jdk && \
		 export PATH=\$$JAVA_HOME/bin:\$$PATH && \
		 /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
		 -cd /usr/share/wazuh-indexer/opensearch-security/ \
		 -icl -h wazuh-indexer -p 9200 \
		 -cacert /usr/share/wazuh-indexer/certs/root-ca.pem \
		 -cert /usr/share/wazuh-indexer/certs/admin.pem \
		 -key /usr/share/wazuh-indexer/certs/admin-key.pem -nhnv"

down:
	docker compose down

restart:
	docker compose restart

logs:
	docker compose logs -f --tail=100

# ── Health ────────────────────────────────────────────────────────────────────
health:
	@bash scripts/healthcheck.sh

# ── Testing ───────────────────────────────────────────────────────────────────
test: test-backend test-caching test-scheduler
	@echo ""
	@echo "✓ All test suites passed."

test-backend:
	@echo "Running backend integration tests..."
	cd backend && pip install -q -r requirements-test.txt && pytest tests/ -v

test-caching:
	@echo "Running caching service tests..."
	cd caching && pip install -q -r requirements-test.txt && pytest tests/ -v

test-scheduler:
	@echo "Running scheduler tests..."
	cd scheduler && pip install -q -r requirements-test.txt && pytest tests/ -v

# ── Database ──────────────────────────────────────────────────────────────────
migrate:
	@bash scripts/migrate.sh upgrade head

migrate-history:
	@bash scripts/migrate.sh history

migrate-current:
	@bash scripts/migrate.sh current

backup:
	@bash scripts/backup.sh

restore:
	@[ -n "$(FILE)" ] || (echo "Usage: make restore FILE=./backups/cyguru_backup_*.sql.gz" && exit 1)
	@bash scripts/restore.sh "$(FILE)"

export:
	@bash scripts/export-db.sh ./exports

# ── Setup ─────────────────────────────────────────────────────────────────────
install-deps:
	cd backend   && pip install -r requirements-test.txt
	cd caching   && pip install -r requirements-test.txt
	cd scheduler && pip install -r requirements-test.txt
	@echo "All test dependencies installed."
