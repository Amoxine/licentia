#!/usr/bin/env bash
set -euo pipefail

# DB & Secrets backup script for Licentia
BACKUP_DIR="${BACKUP_DIR:-./backups}"
mkdir -p "$BACKUP_DIR"

TIMESTAMP=$(date +%Y%m%dT%H%M%S)
BACKUP_NAME="licentia_backup_$TIMESTAMP"
TEMP_DIR="$BACKUP_DIR/$BACKUP_NAME"
mkdir -p "$TEMP_DIR/secrets"

echo "=== Licentia Backup ==="

# 1. Back up database
echo "Backing up PostgreSQL database..."
if docker compose ps --format '{{.Service}}' | grep -q "licentia-db"; then
  docker compose exec -T licentia-db pg_dump -U licentia -d licentia > "$TEMP_DIR/database.sql"
elif [ -n "${DATABASE_URL:-}" ]; then
  pg_dump "$DATABASE_URL" > "$TEMP_DIR/database.sql"
else
  echo "Warning: Database not running and DATABASE_URL is empty. Skipping DB dump."
fi

# 2. Back up keys/secrets
echo "Backing up signing keys..."
SECRETS_DIR="$(dirname "$0")/../secrets"
if [ -d "$SECRETS_DIR" ]; then
  cp -R "$SECRETS_DIR"/* "$TEMP_DIR/secrets/" 2>/dev/null || true
else
  echo "Warning: secrets directory not found at $SECRETS_DIR."
fi

# 3. Create tarball
tar -czf "$BACKUP_DIR/$BACKUP_NAME.tar.gz" -C "$BACKUP_DIR" "$BACKUP_NAME"
rm -rf "$TEMP_DIR"

echo "Backup successfully created at: $BACKUP_DIR/$BACKUP_NAME.tar.gz"
