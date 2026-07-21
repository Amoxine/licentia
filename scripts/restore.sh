#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <backup_file.tar.gz>" >&2
  exit 1
fi

BACKUP_FILE="$1"

if [ ! -f "$BACKUP_FILE" ]; then
  echo "Error: Backup file $BACKUP_FILE does not exist." >&2
  exit 1
fi

TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

echo "=== Licentia Restore ==="

# 1. Extract backup
echo "Extracting backup..."
tar -xzf "$BACKUP_FILE" -C "$TEMP_DIR"
# Find the backup directory name inside TEMP_DIR
BACKUP_NAME=$(ls "$TEMP_DIR")
EXTRACTED_DIR="$TEMP_DIR/$BACKUP_NAME"

# 2. Restore keys/secrets
echo "Restoring signing keys..."
SECRETS_DIR="$(dirname "$0")/../secrets"
mkdir -p "$SECRETS_DIR"
if [ -d "$EXTRACTED_DIR/secrets" ]; then
  cp -R "$EXTRACTED_DIR/secrets"/* "$SECRETS_DIR/" 2>/dev/null || true
  echo "Secrets restored to $SECRETS_DIR"
fi

# 3. Restore database
if [ -f "$EXTRACTED_DIR/database.sql" ]; then
  echo "Restoring PostgreSQL database..."
  if docker compose ps --format '{{.Service}}' | grep -q "licentia-db"; then
    # Recreate public schema to wipe database clean before restoring
    docker compose exec -T licentia-db psql -U licentia -d licentia -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
    docker compose exec -T licentia-db psql -U licentia -d licentia < "$EXTRACTED_DIR/database.sql"
  elif [ -n "${DATABASE_URL:-}" ]; then
    psql "$DATABASE_URL" -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
    psql "$DATABASE_URL" < "$EXTRACTED_DIR/database.sql"
  else
    echo "Error: Database backup exists but database is not running and DATABASE_URL is not set." >&2
    exit 1
  fi
fi

echo "Restore successfully completed."
