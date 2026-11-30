#!/usr/bin/env bash
set -euo pipefail
umask 077

# DB backup script for Licentia.
# Usage: backup.sh [--include-secrets]
# The signing keys are only included with --include-secrets, which requires
# BACKUP_GPG_RECIPIENT. When BACKUP_GPG_RECIPIENT is set the archive is always
# gpg-encrypted (<name>.tar.gz.gpg) and no plaintext tarball is ever written.
INCLUDE_SECRETS=false
for arg in "$@"; do
  case "$arg" in
    --include-secrets) INCLUDE_SECRETS=true ;;
    *) echo "Usage: $0 [--include-secrets]" >&2; exit 1 ;;
  esac
done

SECRETS_DIR="$(dirname "$0")/../secrets"
KEY_NAMES=(license-private-key.pem license-public-key.pem)

# Fail before doing any work: a backup that was asked to contain the keys must contain both.
if [ "$INCLUDE_SECRETS" = true ]; then
  if [ -z "${BACKUP_GPG_RECIPIENT:-}" ]; then
    echo "Error: --include-secrets requires BACKUP_GPG_RECIPIENT; the signing key is never written to an unencrypted backup." >&2
    exit 1
  fi
  for name in "${KEY_NAMES[@]}"; do
    key="$SECRETS_DIR/$name"
    if [ -L "$key" ]; then reason="is a symlink (refusing to follow it)"
    elif [ ! -f "$key" ]; then reason="is missing or not a regular file"
    elif [ ! -r "$key" ]; then reason="is not readable"
    else continue
    fi
    echo "Error: --include-secrets: signing key $key $reason." >&2
    exit 1
  done
fi

# Locate the database before doing any work. The compose DB container is found by its labels,
# not via `docker compose`, which needs every required ${VAR:?} interpolated and fails under cron.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CID="$(docker ps -q --filter "label=com.docker.compose.service=licentia-db" --filter "label=com.docker.compose.project.working_dir=$ROOT" 2>/dev/null | head -n1 || true)"
if [ -z "$CID" ] && [ -z "${DATABASE_URL:-}" ]; then
  echo "Error: no running licentia-db container for $ROOT and DATABASE_URL is empty; refusing to create a backup without the database." >&2
  exit 1
fi

BACKUP_DIR="${BACKUP_DIR:-./backups}"
mkdir -p "$BACKUP_DIR"

TIMESTAMP=$(date +%Y%m%dT%H%M%S)
BACKUP_NAME="licentia_backup_$TIMESTAMP"
ARCHIVE="$BACKUP_DIR/$BACKUP_NAME.tar.gz"
if [ -n "${BACKUP_GPG_RECIPIENT:-}" ]; then
  ARCHIVE="$ARCHIVE.gpg"
fi
if [ -e "$ARCHIVE" ]; then
  echo "Error: $ARCHIVE already exists; not replacing it." >&2
  exit 1
fi

# Plaintext (dump, keys) is staged outside BACKUP_DIR, in a mode-700 dir (tmpfs when
# XDG_RUNTIME_DIR is set), so only the final archive is ever written to BACKUP_DIR.
# The EXIT trap also fires on INT/TERM; SIGKILL or power loss can leave the staging dir behind.
PARTIAL=""
STAGE=$(mktemp -d "${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/licentia-backup.XXXXXX")
trap 'rm -rf "$STAGE"; if [ -n "$PARTIAL" ]; then rm -f "$PARTIAL"; fi' EXIT
TEMP_DIR="$STAGE/$BACKUP_NAME"
mkdir "$TEMP_DIR"

echo "=== Licentia Backup ==="

# 1. Back up database (a backup without the database must never report success)
echo "Backing up PostgreSQL database..."
if [ -n "$CID" ]; then
  docker exec -i "$CID" pg_dump -U licentia -d licentia > "$TEMP_DIR/database.sql"
else
  pg_dump "$DATABASE_URL" > "$TEMP_DIR/database.sql"
fi
if [ ! -s "$TEMP_DIR/database.sql" ]; then
  echo "Error: the database dump is empty; no backup created." >&2
  exit 1
fi

# 2. Back up keys/secrets (opt-in, encrypted only; presence was verified above)
if [ "$INCLUDE_SECRETS" = true ]; then
  echo "Backing up signing keys..."
  mkdir "$TEMP_DIR/secrets"
  for name in "${KEY_NAMES[@]}"; do
    cp "$SECRETS_DIR/$name" "$TEMP_DIR/secrets/$name"
  done
else
  echo "Signing keys not included (back them up separately, or use --include-secrets with BACKUP_GPG_RECIPIENT)."
fi

# 3. Create tarball: written to an unpredictable hidden file in BACKUP_DIR (same filesystem), then
# renamed without ever replacing an existing archive, so a failed or concurrent run never leaves
# or produces a truncated/clobbered archive under the final name.
PARTIAL=$(mktemp "$BACKUP_DIR/.$BACKUP_NAME.XXXXXX")
if [ -n "${BACKUP_GPG_RECIPIENT:-}" ]; then
  tar -czf - -C "$STAGE" "$BACKUP_NAME" | gpg --batch --yes --encrypt --recipient "$BACKUP_GPG_RECIPIENT" -o "$PARTIAL"
else
  tar -czf "$PARTIAL" -C "$STAGE" "$BACKUP_NAME"
fi
chmod 600 "$PARTIAL"
if ! mv -nT "$PARTIAL" "$ARCHIVE" || [ -e "$PARTIAL" ]; then
  echo "Error: could not create $ARCHIVE (it already exists?); not replacing it." >&2
  exit 1
fi

echo "Backup successfully created at: $ARCHIVE"
