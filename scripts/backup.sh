#!/usr/bin/env bash
# backup.sh — Create a timestamped, compressed PostgreSQL backup
# Usage:  ./scripts/backup.sh [--dir /path/to/backups]
set -euo pipefail

BACKUP_DIR="./backups"
while [[ $# -gt 0 ]]; do
  case $1 in
    --dir) BACKUP_DIR="$2"; shift 2 ;;
    *) echo "Unknown argument: $1"; exit 1 ;;
  esac
done

# Load .env if it exists
if [ -f .env ]; then
  export $(grep -v '^#' .env | grep -v '^$' | xargs)
fi

POSTGRES_USER="${POSTGRES_USER:-cyguru}"
POSTGRES_DB="${POSTGRES_DB:-cyguru}"
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
FILENAME="cyguru_backup_${TIMESTAMP}.sql.gz"
FILEPATH="${BACKUP_DIR}/${FILENAME}"

mkdir -p "$BACKUP_DIR"

echo "========================================"
echo " Cyguru Database Backup"
echo " Database : $POSTGRES_DB"
echo " Timestamp: $TIMESTAMP"
echo "========================================"

# Run pg_dump inside the postgres container and compress output
docker compose exec -T postgres \
  pg_dump \
    --username="$POSTGRES_USER" \
    --no-password \
    --format=plain \
    --no-owner \
    --no-acl \
    "$POSTGRES_DB" | gzip > "$FILEPATH"

SIZE=$(du -h "$FILEPATH" | cut -f1)
echo ""
echo "✓ Backup complete"
echo "  File : $FILEPATH"
echo "  Size : $SIZE"
echo ""

# Keep only the last 30 backups
BACKUP_COUNT=$(ls -1 "${BACKUP_DIR}"/cyguru_backup_*.sql.gz 2>/dev/null | wc -l)
if [ "$BACKUP_COUNT" -gt 30 ]; then
  EXCESS=$((BACKUP_COUNT - 30))
  ls -1t "${BACKUP_DIR}"/cyguru_backup_*.sql.gz | tail -n "$EXCESS" | xargs rm -f
  echo "  Pruned $EXCESS old backup(s), keeping last 30."
fi
