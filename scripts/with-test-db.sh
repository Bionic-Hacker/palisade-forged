#!/usr/bin/env bash
# Run a command against a throwaway PostgreSQL prepared exactly like the real one.
#
#   scripts/with-test-db.sh python -m pytest
#
# - Same image as the dev stack, bootstrapped by the same db/bootstrap-roles.sh (ADR-0015).
# - Bound to 127.0.0.1 on a random free port; data lives in tmpfs and vanishes on exit.
# - Fresh random passwords every run; nothing is written to disk.
# - The container is removed on exit, whether the command passes, fails, or is interrupted.
set -euo pipefail

IMAGE="${TEST_DB_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}"
NAME="palisade-testdb-$$"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rand() { openssl rand -hex 24; }

admin_password="$(rand)"
PALISADE_DB_MIGRATOR_PASSWORD="$(rand)"
PALISADE_DB_PASSWORD="$(rand)"
export PALISADE_DB_MIGRATOR_PASSWORD PALISADE_DB_PASSWORD

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

docker run -d --rm --name "$NAME" \
  -p 127.0.0.1::5432 \
  --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_DB=palisade_test \
  -e POSTGRES_USER=palisade_admin \
  -e POSTGRES_PASSWORD="$admin_password" \
  -e PALISADE_DB_MIGRATOR_PASSWORD \
  -e PALISADE_DB_APP_PASSWORD="$PALISADE_DB_PASSWORD" \
  -v "$ROOT/db/bootstrap-roles.sh:/docker-entrypoint-initdb.d/10-bootstrap-roles.sh:ro" \
  "$IMAGE" >/dev/null

# TCP readiness only becomes true after initialisation (including the role bootstrap) finishes.
for _ in $(seq 1 60); do
  if docker exec "$NAME" pg_isready -q -h 127.0.0.1 -U palisade_admin -d palisade_test; then
    break
  fi
  sleep 1
done
docker exec "$NAME" pg_isready -q -h 127.0.0.1 -U palisade_admin -d palisade_test || {
  echo "Test database did not become ready; container log follows:" >&2
  docker logs "$NAME" >&2
  exit 1
}

port="$(docker port "$NAME" 5432/tcp | head -n1 | sed 's/.*://')"
export PALISADE_DB_HOST=127.0.0.1 PALISADE_DB_PORT="$port" PALISADE_DB_NAME=palisade_test
export PALISADE_REQUIRE_DB=1

"$@"
