#!/usr/bin/env bash
set -euo pipefail
umask 077

# Restore a backup made by backup.sh.
# SECURITY: ONLY RESTORE ARCHIVES YOU CREATED YOURSELF. Backups carry no authenticity: gpg
# encryption proves nothing about who made the file (anyone holding the recipient's public key can
# create a valid .gpg), and a plain .tar.gz is just a tarball. database.sql is piped into psql,
# which also executes backslash meta-commands: a `\!` line runs shell commands on the machine
# executing this script (in the DATABASE_URL path as the operator, possibly root; in the container
# path inside the DB container). The signing keys it carries also become this authority's identity.
# Proper hardening (future work): back up with `pg_dump -Fc` and restore with `pg_restore`, which
# never interprets meta-commands.

# Prints host/dbname of DATABASE_URL only; userinfo and ?query (which may carry a password) are
# stripped, and anything that does not look like host/dbname afterwards is not echoed at all.
db_target() {
  local t="${DATABASE_URL:-}"
  if [ -z "$t" ]; then
    echo "<DATABASE_URL unset>"
    return
  fi
  t="${t#*://}"
  t="${t##*@}"
  t="${t%%\?*}"
  local re='^[]A-Za-z0-9.:_[-]+/[A-Za-z0-9._-]+$'
  if [[ "$t" =~ $re ]]; then
    echo "$t"
  else
    echo "<DATABASE_URL set>"
  fi
}

# Regular file, not a symlink
is_regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
# Present in any form, including a dangling symlink
exists() { [ -e "$1" ] || [ -L "$1" ]; }

YES=false
if [ "${1:-}" = "--yes" ]; then
  YES=true
  shift
fi

if [ $# -ne 1 ]; then
  echo "Usage: $0 [--yes] <backup_file.tar.gz|backup_file.tar.gz.gpg>" >&2
  exit 1
fi

BACKUP_FILE="$1"

if [ ! -f "$BACKUP_FILE" ]; then
  echo "Error: Backup file $BACKUP_FILE does not exist." >&2
  exit 1
fi

if [ "$YES" != true ]; then
  echo "Refusing to restore without --yes." >&2
  echo "This runs DROP SCHEMA public CASCADE on the target database (the licentia-db compose container if running, otherwise $(db_target)) and replaces it with the contents of $BACKUP_FILE." >&2
  echo "Re-run as: $0 --yes $BACKUP_FILE" >&2
  exit 1
fi

TEMP_DIR=$(mktemp -d "${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/licentia-restore.XXXXXX")
# The archive is untrusted: restore permissions first so crafted mode-000 directories cannot block cleanup.
trap 'chmod -R u+rwX "$TEMP_DIR" 2>/dev/null || true; rm -rf "$TEMP_DIR"' EXIT

echo "=== Licentia Restore ==="

# 1. Extract backup (encrypted backups are decrypted straight into tar, no plaintext tarball)
echo "Extracting backup..."
case "$BACKUP_FILE" in
  *.gpg) gpg --batch -d "$BACKUP_FILE" | tar --no-same-owner --no-same-permissions -xzf - -C "$TEMP_DIR" ;;
  *) tar --no-same-owner --no-same-permissions -xzf "$BACKUP_FILE" -C "$TEMP_DIR" ;;
esac

# The archive is untrusted input: exactly one top-level real directory, nothing followed through symlinks
if [ "$(find "$TEMP_DIR" -mindepth 1 -maxdepth 1 | wc -l)" -ne 1 ]; then
  echo "Error: archive must contain exactly one top-level directory." >&2
  exit 1
fi
EXTRACTED_DIR="$(find "$TEMP_DIR" -mindepth 1 -maxdepth 1)"
if [ ! -d "$EXTRACTED_DIR" ] || [ -L "$EXTRACTED_DIR" ]; then
  echo "Error: archive's top-level entry is not a directory." >&2
  exit 1
fi

HAS_DB=false
HAS_SECRETS=false
is_regular "$EXTRACTED_DIR/database.sql" && HAS_DB=true
[ -d "$EXTRACTED_DIR/secrets" ] && [ ! -L "$EXTRACTED_DIR/secrets" ] && HAS_SECRETS=true
if [ "$HAS_DB" != true ] && [ "$HAS_SECRETS" != true ]; then
  echo "Error: archive contains nothing restorable (no database.sql, no secrets/)." >&2
  exit 1
fi

# 2. Restore database first: it is atomic (one transaction, rolled back on any error, including the DROP),
# so a failure here leaves both the database and the keys untouched.
if [ "$HAS_DB" = true ]; then
  # The compose DB container is found by its labels, not via `docker compose`, which needs every
  # required ${VAR:?} interpolated and fails when run without the app's environment.
  ROOT="$(cd "$(dirname "$0")/.." && pwd)"
  CID="$(docker ps -q --filter "label=com.docker.compose.service=licentia-db" --filter "label=com.docker.compose.project.working_dir=$ROOT" 2>/dev/null | head -n1 || true)"
  # Recreate public schema to wipe database clean before restoring, in the same session as the dump
  if [ -n "$CID" ]; then
    echo "Restoring PostgreSQL database (compose container $CID)..."
    { printf 'DROP SCHEMA public CASCADE;\nCREATE SCHEMA public;\n'; cat "$EXTRACTED_DIR/database.sql"; } |
      docker exec -i "$CID" psql -U licentia -d licentia -v ON_ERROR_STOP=1 --single-transaction -f -
  elif [ -n "${DATABASE_URL:-}" ]; then
    echo "Restoring PostgreSQL database ($(db_target))..."
    { printf 'DROP SCHEMA public CASCADE;\nCREATE SCHEMA public;\n'; cat "$EXTRACTED_DIR/database.sql"; } |
      psql -v ON_ERROR_STOP=1 --single-transaction -f - "$DATABASE_URL"
  else
    echo "Error: Database backup exists but no licentia-db container is running for $ROOT and DATABASE_URL is not set." >&2
    exit 1
  fi
fi

# 2b. Mandatory post-restore safety steps (pre-mortem 4), run against the just-restored database only:
# a restore can regress every installation's server-side lease sequence below what clients already hold
# (bumped by a large safety margin so a legitimate renewal is never spuriously rejected as a rollback),
# and it can make a post-backup installation/license look unknown/invalid to a client that activated or
# renewed after the backup point. Recovery mode (cleared only by a manual admin action, once any
# post-backup admin action has been re-applied from an off-box audit-log copy) answers those specific
# refusals with a temporary code instead, so a client goes GRACE, never BLOCKED, during this window.
# CREATE TABLE IF NOT EXISTS: a backup taken before this table existed restores an older schema that
# does not have it yet; this keeps the step idempotent against that case too.
if [ "$HAS_DB" = true ]; then
  POST_RESTORE_SQL='
CREATE TABLE IF NOT EXISTS "authority_state" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "recoveryMode" BOOLEAN NOT NULL DEFAULT false,
    "recoveryModeSetAt" TIMESTAMP(3),
    CONSTRAINT "authority_state_pkey" PRIMARY KEY ("id")
);
UPDATE "installations" SET "lastLeaseSequence" = "lastLeaseSequence" + 100000;
INSERT INTO "authority_state" ("id", "recoveryMode", "recoveryModeSetAt") VALUES (1, true, now())
  ON CONFLICT ("id") DO UPDATE SET "recoveryMode" = true, "recoveryModeSetAt" = now();
'
  echo "Bumping lease sequences and entering recovery mode..."
  if [ -n "$CID" ]; then
    echo "$POST_RESTORE_SQL" | docker exec -i "$CID" psql -U licentia -d licentia -v ON_ERROR_STOP=1 --single-transaction -f -
  else
    echo "$POST_RESTORE_SQL" | psql -v ON_ERROR_STOP=1 --single-transaction -f - "$DATABASE_URL"
  fi
fi

# 3. Restore signing keys: only the two known files, never overwriting, all-or-nothing
# (a mismatched or half private/public pair must be impossible).
KEYS_SKIPPED=false
if [ "$HAS_SECRETS" = true ]; then
  echo "Restoring signing keys..."
  SECRETS_DIR="$(dirname "$0")/../secrets"
  PRIVATE_NAME=license-private-key.pem
  PUBLIC_NAME=license-public-key.pem
  EXTRA=$(find "$EXTRACTED_DIR/secrets" -mindepth 1 -maxdepth 1 ! -name "$PRIVATE_NAME" ! -name "$PUBLIC_NAME" | wc -l)
  if [ "$EXTRA" -ne 0 ]; then
    echo "Warning: ignoring $EXTRA unexpected entries in the archive's secrets/ (only the two signing key files are ever restored)." >&2
  fi
  if ! is_regular "$EXTRACTED_DIR/secrets/$PRIVATE_NAME" || ! is_regular "$EXTRACTED_DIR/secrets/$PUBLIC_NAME"; then
    echo "Warning: archive does not contain both signing key files as regular files; no keys restored." >&2
    KEYS_SKIPPED=true
  elif exists "$SECRETS_DIR/$PRIVATE_NAME" || exists "$SECRETS_DIR/$PUBLIC_NAME"; then
    echo "Warning: a signing key already exists in $SECRETS_DIR; not overwriting, and not restoring either key file." >&2
    KEYS_SKIPPED=true
  else
    mkdir -p -m 700 "$SECRETS_DIR"
    # Stage both keys next to their final paths (same filesystem), then rename without replacing.
    TMP_PRIVATE=$(mktemp "$SECRETS_DIR/.$PRIVATE_NAME.XXXXXX")
    TMP_PUBLIC=$(mktemp "$SECRETS_DIR/.$PUBLIC_NAME.XXXXXX")
    PRIVATE_MOVED=false
    install_pair() {
      install -m 600 "$EXTRACTED_DIR/secrets/$PRIVATE_NAME" "$TMP_PRIVATE" || return 1
      install -m 644 "$EXTRACTED_DIR/secrets/$PUBLIC_NAME" "$TMP_PUBLIC" || return 1
      mv -nT "$TMP_PRIVATE" "$SECRETS_DIR/$PRIVATE_NAME" && [ ! -e "$TMP_PRIVATE" ] || return 1
      PRIVATE_MOVED=true
      mv -nT "$TMP_PUBLIC" "$SECRETS_DIR/$PUBLIC_NAME" && [ ! -e "$TMP_PUBLIC" ] || return 1
    }
    if install_pair; then
      echo "Signing keys restored to $SECRETS_DIR"
    else
      # Never leave a half pair: remove the temps and the private key if it was already moved into place.
      rm -f "$TMP_PRIVATE" "$TMP_PUBLIC"
      if [ "$PRIVATE_MOVED" = true ]; then rm -f "$SECRETS_DIR/$PRIVATE_NAME"; fi
      echo "Error: could not install the signing key pair into $SECRETS_DIR; no keys restored." >&2
      exit 1
    fi
  fi
fi

if [ "$KEYS_SKIPPED" = true ]; then
  echo "Signing keys were NOT restored (see warnings above)."
fi
echo "Restore successfully completed."
