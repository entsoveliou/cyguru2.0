#!/usr/bin/env bash
# restore.sh — Restore a Cyguru database from a compressed backup
# Usage:  ./scripts/restore.sh <backup_file.sql.gz>
# Example: ./scripts/restore.sh ./backups/cyguru_backup_2026-12-20_10-00-00.sql.gz
set -euo pipefail

if [ -z "${1:-}" ]; then
  echo "Usage: ./scripts/restore.sh <backup_file.sql.gz>"
  echo ""
  echo "Available backups:"
  ls -1t ./backups/cyguru_backup_*.sql.gz 2>/dev/null || echo "  (none found)"
  exit 1
fi

BACKUP_FILE="$1"
if [ ! -f "$BACKUP_FILE" ]; then
  echo "Error: backup file not found: $BACKUP_FILE"
  exit 1
fi

# Load .env if it exists
if [ -f .env ]; then
  export $(grep -v '^#' .env | grep -v '^$' | xargs)
fi

POSTGRES_USER="${POSTGRES_USER:-cyguru}"
POSTGRES_DB="${POSTGRES_DB:-cyguru}"

echo "========================================"
echo " Cyguru Database Restore"
echo " Source   : $BACKUP_FILE"
echo " Database : $POSTGRES_DB"
echo "========================================"
echo ""
echo "WARNING: This will DROP and RECREATE the '$POSTGRES_DB' database."
read -r -p "Are you sure? Type 'yes' to continue: " CONFIRM
if [ "$CONFIRM" != "yes" ]; then
  echo "Aborted."
  exit 1
fi

echo ""
echo "Step 1: Dropping existing database..."
docker compose exec -T postgres \
  psql --username="$POSTGRES_USER" --dbname=postgres \
  -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$POSTGRES_DB' AND pid <> pg_backend_pid();" \
  -c "DROP DATABASE IF EXISTS $POSTGRES_DB;" \
  -c "CREATE DATABASE $POSTGRES_DB OWNER $POSTGRES_USER;"

echo "Step 2: Restoring from backup..."
gunzip -c "$BACKUP_FILE" | docker compose exec -T postgres \
  psql --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"

echo "Step 3: Applying any pending migrations..."
docker compose exec backend sh -c "cd /app && DATABASE_URL=\$DATABASE_URL alembic upgrade head" || true

echo ""
echo "✓ Restore complete."
echo "  Restart services if they were running: docker compose restart backend scheduler"
