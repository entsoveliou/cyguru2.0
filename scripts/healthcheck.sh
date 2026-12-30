#!/usr/bin/env bash
# healthcheck.sh — Verify all Cyguru services are healthy after compose up
# Usage: ./scripts/healthcheck.sh
set -euo pipefail

BACKEND_URL="http://localhost/api/v1"
SCHEDULER_URL="http://localhost:8001"
CACHING_URL="http://localhost/cache"
MAILPIT_URL="http://localhost:8025"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS=0
FAIL=0

check() {
  local name="$1"
  local url="$2"
  local expected="${3:-200}"

  HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "$url" 2>/dev/null || echo "000")
  if [ "$HTTP_CODE" = "$expected" ]; then
    echo -e "  ${GREEN}✓${NC} $name ($HTTP_CODE)"
    PASS=$((PASS + 1))
  else
    echo -e "  ${RED}✗${NC} $name — expected $expected, got $HTTP_CODE"
    FAIL=$((FAIL + 1))
  fi
}

echo ""
echo "========================================"
echo " Cyguru Health Check"
echo "========================================"
echo ""

echo "Docker containers:"
docker compose ps --format "  {{.Name}}: {{.Status}}" 2>/dev/null || true
echo ""

echo "Service endpoints:"
check "Backend /health"     "$BACKEND_URL/../health"
check "Backend /docs"       "$BACKEND_URL/../docs"
check "Backend auth/login"  "$BACKEND_URL/auth/login" "405"  # POST only → 405 on GET
check "Scheduler /health"   "$SCHEDULER_URL/health"
check "MailPit web UI"      "$MAILPIT_URL"

echo ""
echo "Database connectivity:"
docker compose exec -T postgres pg_isready -U "${POSTGRES_USER:-cyguru}" > /dev/null 2>&1 \
  && echo -e "  ${GREEN}✓${NC} PostgreSQL ready" && PASS=$((PASS + 1)) \
  || (echo -e "  ${RED}✗${NC} PostgreSQL not ready" && FAIL=$((FAIL + 1)))

echo ""
echo "Redis connectivity:"
docker compose exec -T redis redis-cli -a "${REDIS_PASSWORD:-}" ping > /dev/null 2>&1 \
  && echo -e "  ${GREEN}✓${NC} Redis PONG" && PASS=$((PASS + 1)) \
  || (echo -e "  ${RED}✗${NC} Redis not responding" && FAIL=$((FAIL + 1)))

echo ""
echo "========================================"
echo -e " Results: ${GREEN}$PASS passed${NC} · ${RED}$FAIL failed${NC}"
echo "========================================"
echo ""

if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
