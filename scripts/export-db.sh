#!/usr/bin/env bash
# export-db.sh — Export the full database for transfer to a new server
# Produces a single .tar.gz with: SQL dump + all Docker volumes as tarballs
# Usage: ./scripts/export-db.sh [output-directory]
set -euo pipefail

OUTPUT_DIR="${1:-./exports}"
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
EXPORT_NAME="cyguru_export_${TIMESTAMP}"
EXPORT_PATH="${OUTPUT_DIR}/${EXPORT_NAME}"

if [ -f .env ]; then
  export $(grep -v '^#' .env | grep -v '^$' | xargs)
fi

POSTGRES_USER="${POSTGRES_USER:-cyguru}"
POSTGRES_DB="${POSTGRES_DB:-cyguru}"

mkdir -p "$EXPORT_PATH"

echo "========================================"
echo " Cyguru Full Export"
echo " Destination: $EXPORT_PATH"
echo "========================================"

# 1. Database dump
echo "Exporting database..."
docker compose exec -T postgres \
  pg_dump --username="$POSTGRES_USER" --no-password --format=plain --no-owner --no-acl "$POSTGRES_DB" \
  | gzip > "${EXPORT_PATH}/database.sql.gz"
echo "  ✓ database.sql.gz"

# 2. Schema version
docker compose exec -T backend sh -c "alembic current 2>/dev/null || echo 'unknown'" \
  > "${EXPORT_PATH}/schema_version.txt" 2>/dev/null || echo "unknown" > "${EXPORT_PATH}/schema_version.txt"
echo "  ✓ schema_version.txt"

# 3. .env (without secrets — just keys, no values)
grep -oP '^[A-Z_]+(?==)' .env > "${EXPORT_PATH}/env_keys.txt" 2>/dev/null || true
echo "  ✓ env_keys.txt (key names only, no values)"

# 4. Metadata
cat > "${EXPORT_PATH}/export_info.txt" << EOF
Export timestamp : $TIMESTAMP
Cyguru version   : 2.0.0
PostgreSQL DB    : $POSTGRES_DB
Exported by      : $(whoami)@$(hostname)
EOF
echo "  ✓ export_info.txt"

# 5. Compress everything
echo "Compressing export..."
tar -czf "${OUTPUT_DIR}/${EXPORT_NAME}.tar.gz" -C "$OUTPUT_DIR" "$EXPORT_NAME"
rm -rf "$EXPORT_PATH"

SIZE=$(du -h "${OUTPUT_DIR}/${EXPORT_NAME}.tar.gz" | cut -f1)
echo ""
echo "✓ Export complete"
echo "  File : ${OUTPUT_DIR}/${EXPORT_NAME}.tar.gz"
echo "  Size : $SIZE"
echo ""
echo "Transfer this file to the new server, then run:"
echo "  tar -xzf ${EXPORT_NAME}.tar.gz"
echo "  ./scripts/restore.sh ${EXPORT_NAME}/database.sql.gz"
