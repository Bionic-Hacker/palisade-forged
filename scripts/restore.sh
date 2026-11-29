#!/usr/bin/env bash
# Restore an encrypted backup (docs/runbooks/backup-restore.md). This REPLACES the database.
#
#   make restore FILE=backups/palisade-20261127T180000Z.dump.gpg
#
# 1. Decrypts with PALISADE_BACKUP_PASSPHRASE (gpg's integrity check refuses a tampered file).
# 2. Stops the API, the worker and the web proxy, so nothing writes during the restore.
# 3. Replaces the application schema in a single transaction: the backup lands whole, or the
#    database is left exactly as it was.
# 4. Starts them, waits until the API is ready, and verifies every tenant's audit hash chain. A restore whose chain does not
#    verify is reported as a failure: the evidence did not survive intact.
set -euo pipefail
cd "$(dirname "$0")/.."

file="${1:-}"
[[ -n "$file" && -f "$file" ]] || {
  echo "Usage: make restore FILE=backups/palisade-<time>.dump.gpg" >&2
  exit 2
}
command -v gpg >/dev/null || { echo "gpg is required: sudo apt install gnupg" >&2; exit 2; }
pass=$(grep -E '^PALISADE_BACKUP_PASSPHRASE=' .env 2>/dev/null | cut -d= -f2- || true)
[[ -n "$pass" ]] || {
  echo "PALISADE_BACKUP_PASSPHRASE is not in .env: add the passphrase this backup was made with." >&2
  exit 2
}

if [[ "${RESTORE_CONFIRM:-}" != "yes" ]]; then
  echo "This replaces the whole database with $file."
  read -r -p "Type 'restore' to continue: " answer
  [[ "$answer" == "restore" ]] || { echo "Cancelled."; exit 1; }
fi

umask 077
work=$(mktemp -d)
api_stopped=0
cleanup() {
  rm -rf "$work"
  if ((api_stopped)); then docker compose start api worker web >/dev/null || true; fi
}
trap cleanup EXIT

GNUPGHOME="$work" gpg --batch --quiet --yes --no-symkey-cache --pinentry-mode loopback \
  --passphrase-fd 3 --decrypt --output "$work/palisade.dump" "$file" 3<<<"$pass" || {
  echo "Could not decrypt $file: wrong passphrase, or the file was altered." >&2
  exit 1
}

# The worker stops too (it writes), and the web proxy (nginx resolves the API address once).
docker compose stop web worker api
api_stopped=1
# shellcheck disable=SC2016  # $POSTGRES_* expand inside the database container
# The restore is one transaction: the application schema is dropped (so tables a later migration
# added cannot linger) and rebuilt from the backup. Any error rolls the lot back, leaving the
# database exactly as it was. The dump is copied into the container's memory-backed /tmp first,
# because pg_restore needs a seekable file, not a pipe.
docker compose exec -T db sh -c 'umask 077 && cat >/tmp/restore.dump &&
  { echo "DROP SCHEMA IF EXISTS palisade CASCADE;"; pg_restore --file=- /tmp/restore.dump; } |
    PGOPTIONS="-c client_min_messages=warning" psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
      --quiet --no-psqlrc --single-transaction -v ON_ERROR_STOP=1 >/dev/null
  status=$?; rm -f /tmp/restore.dump; exit $status' <"$work/palisade.dump" || {
  echo "The restore failed and was rolled back: the database is unchanged." >&2
  exit 1
}
docker compose start api worker web
api_stopped=0

port=$(sed -n 's/^PALISADE_WEB_PORT=//p' .env)
ready=0
for _ in $(seq 40); do
  curl -fs -o /dev/null "http://localhost:${port:-8080}/api/v1/ready" && { ready=1; break; }
  sleep 3
done
((ready)) || { echo "The data is restored, but the API did not become ready: see make logs." >&2; exit 1; }

echo "Restored. Verifying the audit chains:"
docker compose exec -T api python -m app.cli verify-audit
echo "Restore complete: every tenant's audit chain verifies."
