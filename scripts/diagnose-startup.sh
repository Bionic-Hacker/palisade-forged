#!/usr/bin/env bash
# Explain a failed `make dev` in plain words. Run automatically by `make dev` when
# `docker compose up` fails; safe to run by hand. Reads container state and logs only.
set -uo pipefail

migrate_logs="$(docker compose logs --no-color migrate 2>/dev/null | tail -n 60)"
db_logs="$(docker compose logs --no-color db 2>/dev/null | tail -n 60)"

echo
echo "Startup diagnosis"
echo "-----------------"

# A host port already taken (often another local stack, such as SentinelEdge, on 8080/8000).
port_of() { local v; v="$(sed -n "s/^$1=//p" .env 2>/dev/null | tail -n1 || true)"; echo "${v:-$2}"; }
busy=""
for entry in "PALISADE_WEB_PORT:$(port_of PALISADE_WEB_PORT 8080)" \
             "PALISADE_API_PORT:$(port_of PALISADE_API_PORT 8000)"; do
  var="${entry%%:*}"; port="${entry#*:}"
  holders="$(docker ps --filter "publish=$port" --format '{{.Names}}' 2>/dev/null | grep -v '^palisade-' | paste -sd ' ' -)"
  ours="$(docker ps --filter "publish=$port" --format '{{.Names}}' 2>/dev/null | grep '^palisade-')"
  if [[ -n "$holders" ]]; then
    busy+="  port $port ($var) is in use by container(s): $holders"$'\n'
  elif [[ -z "$ours" ]] && (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    busy+="  port $port ($var) is in use by another program (see: sudo ss -ltnp | grep :$port)"$'\n'
  fi
done
if [[ -n "$busy" ]]; then
  printf 'A port Palisade Forged publishes is already taken:\n%s\n' "$busy"
  cat <<'EOF'
Fix, either:
  1. stop the other stack (for SentinelEdge: `make down` in its folder), then `make dev`; or
  2. give Palisade Forged other ports in .env, for example:
       PALISADE_WEB_PORT=8081
       PALISADE_API_PORT=8001
     and make the first PALISADE_PUBLIC_ORIGINS entry http://localhost:8081, then `make dev`.

Then recreate the containers this failed run left half-configured (keeps the database):
  docker compose down && make dev
EOF
  exit 0
fi

if grep -qE 'password authentication failed for user "palisade_(migrator|app)"|role "palisade_(migrator|app)" does not exist' <<<"$migrate_logs"; then
  cat <<'EOF'
The database volume was created with different credentials than your current .env.
PostgreSQL creates the Palisade Forged roles only when its volume is first initialised, so
a volume from an earlier .env (or an earlier phase) keeps the old passwords.

Fix (deletes the LOCAL database only; keep your current .env):
  docker compose down -v
  make dev
EOF
  exit 0
fi

if grep -q "Refusing to bootstrap" <<<"$db_logs"; then
  cat <<'EOF'
The database bootstrap refused to run as the application role: your .env predates Phase 2.

Fix (deletes the LOCAL database only):
  make clean && mv .env .env.bak && make env && make dev
EOF
  exit 0
fi

if grep -qiE 'could not translate host name|connection refused|timeout expired' <<<"$migrate_logs"; then
  echo "The migrate container could not reach the database. Check it is healthy:"
  echo "  docker compose ps -a"
  echo "  docker compose logs db | tail -30"
  exit 0
fi

echo "No known cause matched. If an earlier \`make dev\` failed partway, recreate the containers"
echo "first (keeps the database):  docker compose down && make dev"
echo
echo "The last lines from the migrate and db containers:"
echo
echo "== migrate =="
tail -n 15 <<<"$migrate_logs"
echo
echo "== db =="
tail -n 15 <<<"$db_logs"
