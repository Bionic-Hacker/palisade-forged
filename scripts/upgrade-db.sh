#!/usr/bin/env bash
# Move the local database from PostgreSQL 17 to 18 (docs/runbooks/database-upgrade.md).
#
#   make upgrade-db
#
# A major version cannot open an older one's data folder, so the data is dumped and restored:
#
#   1. Stops the stack. Starts PostgreSQL 17 on the old volume in a throwaway container with no
#      network, and counts the rows in every table.
#   2. Writes an encrypted backup with PostgreSQL 17's own pg_dump (as make backup does), and
#      proves it decrypts and lists before going on.
#   3. Starts the stack on PostgreSQL 18 with a new, empty volume, and restores the backup with
#      make restore, which verifies every tenant's audit hash chain.
#   4. Applies any migrations the backup predates, counts the rows again, and compares.
#
# The PostgreSQL 17 volume is never deleted or changed by the upgrade itself, so the way back is
# always there: check out the previous commit and make dev. Remove the old volume yourself once
# you are satisfied (the command is printed at the end).
set -euo pipefail
cd "$(dirname "$0")/.."

old_volume=palisade_db-data
new_volume=palisade_db-data-18
old_image="postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
temp=palisade-pg17-upgrade
dir="${BACKUP_DIR:-backups}"

say() { printf '\n== %s\n' "$*"; }
fail() { printf '\nUpgrade stopped: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || fail "docker is required."
command -v gpg >/dev/null || fail "gpg is required: sudo pacman -S gnupg (or apt install gnupg)."
[[ -f .env ]] || fail "no .env here. Run this from your Palisade Forged clone."

env_value() { sed -n "s/^$1=//p" .env | tail -n 1; }
user=$(env_value POSTGRES_USER)
db=$(env_value POSTGRES_DB)
pass=$(env_value PALISADE_BACKUP_PASSPHRASE)
[[ -n "$user" && -n "$db" ]] || fail "POSTGRES_USER and POSTGRES_DB must be set in .env."

if ! docker volume inspect "$old_volume" >/dev/null 2>&1; then
  echo "Nothing to upgrade: there is no PostgreSQL 17 volume ($old_volume)."
  exit 0
fi
if docker volume inspect "$new_volume" >/dev/null 2>&1; then
  fail "the PostgreSQL 18 volume ($new_volume) already exists.
- If the upgrade finished, there is nothing to do. Remove the old volume when you are satisfied:
    docker volume rm $old_volume
- If an earlier attempt stopped part way, your data is still safe in $old_volume. Remove the new
  volume and run this again:
    docker compose down && docker volume rm $new_volume && make upgrade-db"
fi

if [[ -z "$pass" ]]; then
  pass=$(openssl rand -base64 33 | tr -d '\n')
  {
    printf '\n# Encrypts database backups (make backup). Keep a copy OUTSIDE this machine, in a\n'
    printf '# password manager: without it no backup can be restored.\n'
    printf 'PALISADE_BACKUP_PASSPHRASE=%s\n' "$pass"
  } >>.env
  echo "Created PALISADE_BACKUP_PASSPHRASE in .env. Copy it into a password manager now."
fi

if [[ "${UPGRADE_CONFIRM:-}" != "yes" ]]; then
  echo "This stops Palisade, backs up the PostgreSQL 17 database and restores it into PostgreSQL 18."
  echo "The PostgreSQL 17 volume ($old_volume) is kept unchanged as the way back."
  read -r -p "Type 'upgrade' to continue: " answer
  [[ "$answer" == "upgrade" ]] || { echo "Cancelled."; exit 1; }
fi

umask 077
gnupg=$(mktemp -d) # a throwaway keyring: nothing touches your own gpg setup or agent
cleanup() {
  docker rm -f "$temp" >/dev/null 2>&1 || true
  rm -rf "$gnupg"
  if [[ -n "${out:-}" ]]; then rm -f "$out.partial"; fi
}
trap cleanup EXIT

gpg_run() {
  GNUPGHOME="$gnupg" gpg --batch --quiet --yes --no-symkey-cache --pinentry-mode loopback \
    --passphrase-fd 3 "$@" 3<<<"$pass"
}

# Every table in the application schema with its exact row count, one per line. The bootstrap
# superuser is not subject to row-level security, so this counts every tenant's rows.
count_sql="SELECT c.relname || ' ' || (xpath('/row/n/text()', query_to_xml(
  format('SELECT count(*) AS n FROM palisade.%I', c.relname), false, true, '')))[1]::text
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'palisade' AND c.relkind IN ('r', 'p') ORDER BY c.relname"

say "1/4 Stopping Palisade and opening the PostgreSQL 17 data"
docker compose stop >/dev/null
docker rm -f "$temp" >/dev/null 2>&1 || true
# The same hardening as the compose service, and no network at all: nothing can reach it.
docker run -d --name "$temp" --network none \
  --read-only --tmpfs /tmp --tmpfs /var/run/postgresql \
  --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID \
  --cap-add SETUID --security-opt no-new-privileges:true \
  -v "$old_volume:/var/lib/postgresql/data" \
  "$old_image" >/dev/null
ready=0
for _ in $(seq 60); do
  docker exec "$temp" pg_isready -q -U "$user" -d "$db" 2>/dev/null && { ready=1; break; }
  sleep 2
done
((ready)) || { docker logs --tail 40 "$temp" >&2; fail "PostgreSQL 17 did not start on $old_volume."; }
version=$(docker exec "$temp" psql -U "$user" -d "$db" -Atc "SHOW server_version")
[[ "$version" == 17.* ]] || fail "expected PostgreSQL 17 in $old_volume, found $version."
before=$(docker exec "$temp" psql -U "$user" -d "$db" -Atc "$count_sql")
[[ -n "$before" ]] || fail "the PostgreSQL 17 database has no Palisade tables to move."
echo "PostgreSQL $version, $(wc -l <<<"$before") tables."

say "2/4 Encrypted backup with PostgreSQL 17's pg_dump"
mkdir -p "$dir"
out="$dir/palisade-pg17-$(date -u +%Y%m%dT%H%M%SZ).dump.gpg"
docker exec "$temp" pg_dump -U "$user" -d "$db" --format=custom |
  gpg_run --symmetric --cipher-algo AES256 --output "$out.partial"
toc=$(gpg_run --decrypt "$out.partial" | docker exec -i "$temp" sh -c 'pg_restore --list && cat >/dev/null') ||
  fail "the backup did not read back; PostgreSQL 17 data untouched in $old_volume."
grep -q 'TABLE DATA palisade audit_log' <<<"$toc" ||
  fail "the backup has no audit log data; PostgreSQL 17 data untouched in $old_volume."
mv "$out.partial" "$out"
echo "Backup written and verified: $out"
docker rm -f "$temp" >/dev/null

say "3/4 Starting PostgreSQL 18 on a new volume, then restoring"
docker compose up --build -d >/dev/null || fail "the stack did not start on PostgreSQL 18 (see make logs).
Your data is in $out and, unchanged, in $old_volume."
RESTORE_CONFIRM=yes ./scripts/restore.sh "$out" ||
  fail "the restore did not complete. Your data is in $out and, unchanged, in $old_volume."

say "4/4 Migrations, then comparing every table"
docker compose run --rm --no-deps migrate >/dev/null
# The web proxy restarts after the API, never before: nginx looks the API's address up once, when
# it starts, and a restarted API container can come back on a different address. (On the owner's
# machine it did, and every request through the proxy failed until web was restarted.)
docker compose restart api worker >/dev/null
docker compose restart web >/dev/null
version=$(docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "SHOW server_version"')
[[ "$version" == 18.* ]] || fail "expected PostgreSQL 18 after the upgrade, found $version."
# shellcheck disable=SC2016  # $POSTGRES_* expand inside the database container
after=$(docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$0"' "$count_sql")
# Every table that existed before must still exist with at least as many rows. More is expected:
# the worker is running again and syncs, and every action is audited. A later migration may add
# tables. Fewer rows, or a missing table, means data was lost.
lost=$(awk 'NR == FNR { after[$1] = $2; next }
  !($1 in after) { print $1 ": missing after the upgrade"; next }
  after[$1] + 0 < $2 + 0 { print $1 ": " $2 " rows before, " after[$1] " after" }' \
  <(printf '%s\n' "$after") <(printf '%s\n' "$before"))
if [[ -n "$lost" ]]; then
  printf '%s\n' "$lost" >&2
  fail "data is missing after the restore. Your data is in $out and, unchanged, in $old_volume."
fi
echo "PostgreSQL $version: all $(wc -l <<<"$before") tables hold every row they held before."

# Ready through the proxy, as a browser reaches it: proves the API, the database and the edge
# all work together after the restarts, not just that the data arrived.
port=$(env_value PALISADE_WEB_PORT)
ready=0
for _ in $(seq 40); do
  curl -fs -o /dev/null "http://localhost:${port:-8080}/api/v1/ready" && { ready=1; break; }
  sleep 3
done
((ready)) || fail "the data is on PostgreSQL 18, but Palisade did not become ready through the web
proxy (see make logs). Your data is also in $out and, unchanged, in $old_volume."
echo "Palisade answers through the web proxy."

cat <<EOF

Upgrade complete: Palisade runs on PostgreSQL $version with every row and audit chain intact.

The PostgreSQL 17 volume is kept, unchanged, as the way back. When you are satisfied (for
example after a day of normal use), remove it yourself:

  docker volume rm $old_volume
EOF
