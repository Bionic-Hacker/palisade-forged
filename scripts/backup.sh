#!/usr/bin/env bash
# Encrypted database backup (docs/runbooks/backup-restore.md).
#
#   make backup                      # writes backups/palisade-<UTC time>.dump.gpg
#   BACKUP_DIR=/mnt/usb make backup  # somewhere else
#
# pg_dump runs inside the database container and streams straight into gpg (AES-256, with an
# integrity check) on this machine: no unencrypted copy ever touches the disk. The passphrase
# comes from PALISADE_BACKUP_PASSPHRASE in .env, created on first use, and reaches gpg through a
# file descriptor, never the command line (where `ps` would show it). Each backup is decrypted and
# listed again before the script reports success, so a backup that cannot be read is not kept.
set -euo pipefail
cd "$(dirname "$0")/.."

dir="${BACKUP_DIR:-backups}"
keep="${BACKUP_KEEP:-14}"

command -v gpg >/dev/null || { echo "gpg is required: sudo apt install gnupg" >&2; exit 2; }
[[ -f .env ]] || { echo "No .env here: run make env first" >&2; exit 2; }

pass=$(grep -E '^PALISADE_BACKUP_PASSPHRASE=' .env | cut -d= -f2- || true)
if [[ -z "$pass" ]]; then
  pass=$(openssl rand -base64 33 | tr -d '\n')
  {
    printf '\n# Encrypts database backups (make backup). Keep a copy OUTSIDE this machine, in a\n'
    printf '# password manager: without it no backup can be restored.\n'
    printf 'PALISADE_BACKUP_PASSPHRASE=%s\n' "$pass"
  } >>.env
  echo "Created PALISADE_BACKUP_PASSPHRASE in .env."
  echo "Copy it into a password manager now: without it, no backup can be restored."
fi

umask 077
mkdir -p "$dir"
out="$dir/palisade-$(date -u +%Y%m%dT%H%M%SZ).dump.gpg"
gnupg=$(mktemp -d) # a throwaway keyring: nothing touches your own gpg setup or agent
trap 'rm -rf "$gnupg"; rm -f "$out.partial"' EXIT

gpg_run() {
  GNUPGHOME="$gnupg" gpg --batch --quiet --yes --no-symkey-cache --pinentry-mode loopback \
    --passphrase-fd 3 "$@" 3<<<"$pass"
}

# shellcheck disable=SC2016  # $POSTGRES_* expand inside the database container
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' |
  gpg_run --symmetric --cipher-algo AES256 --output "$out.partial"

# Prove it reads back: decrypt all of it (gpg checks the integrity tag only at the very end) and
# list the archive's table of contents.
toc=$(gpg_run --decrypt "$out.partial" |
  docker compose exec -T db sh -c 'pg_restore --list && cat >/dev/null') || {
  echo "The backup did not read back; nothing kept." >&2
  exit 1
}
entries=$(grep -cE '^[0-9]+;' <<<"$toc" || true)
if [[ "$entries" -lt 10 ]] || ! grep -q 'TABLE DATA palisade audit_log' <<<"$toc"; then
  echo "The backup is missing data ($entries archive entries); nothing kept." >&2
  exit 1
fi
mv "$out.partial" "$out"
echo "Backup written: $out ($(du -h "$out" | cut -f1), $entries archive entries, verified readable)"

# Keep the newest $keep backups. The names hold a UTC timestamp, so name order is age order.
shopt -s nullglob
all=("$dir"/palisade-*.dump.gpg)
if ((${#all[@]} > keep)); then
  old=("${all[@]:0:${#all[@]}-keep}")
  rm -f -- "${old[@]}"
  echo "Removed ${#old[@]} older backup(s); keeping the newest $keep."
fi
