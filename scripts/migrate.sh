#!/usr/bin/env bash
# migrate.sh — Run Alembic database migrations
# Usage:
#   ./scripts/migrate.sh                    # upgrade to head
#   ./scripts/migrate.sh downgrade -1      # rollback one
#   ./scripts/migrate.sh current           # show current revision
#   ./scripts/migrate.sh history           # show migration history
set -euo pipefail

COMMAND="${1:-upgrade head}"

if [ -f .env ]; then
  export $(grep -v '^#' .env | grep -v '^$' | xargs)
fi

echo "Running: alembic $COMMAND"
docker compose exec backend sh -c "cd /app && alembic $COMMAND"
