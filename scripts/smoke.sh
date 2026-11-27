#!/usr/bin/env bash
# Variables are read inside the quoted expressions passed to check(), which ShellCheck cannot see.
# shellcheck disable=SC2034
# End-to-end smoke test of a running Palisade Forged stack (`make dev` first).
#
# Checks, through the same entry point a browser uses (the web container on :8080):
#   - the SPA is served with its security headers
#   - /api/v1/health and /api/v1/ready answer through the edge proxy
#   - an unknown Host is refused, and refusals still carry security headers
#   - the database is not published on the host
set -euo pipefail

# Ports come from .env (PALISADE_WEB_PORT / PALISADE_API_PORT), defaulting to 8080 / 8000.
web_port="$(sed -n 's/^PALISADE_WEB_PORT=//p' .env 2>/dev/null | tail -n1 || true)"
api_port="$(sed -n 's/^PALISADE_API_PORT=//p' .env 2>/dev/null | tail -n1 || true)"
WEB="${PALISADE_WEB_URL:-http://localhost:${web_port:-8080}}"
API="${PALISADE_API_URL:-http://localhost:${api_port:-8000}}"
failures=0

pass() { printf '  PASS  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }

headers() { curl -s -D - -o /dev/null "$@"; }
has_header() { grep -qi "^$2:" <<<"$1"; }

echo "Palisade Forged smoke test against $WEB"

# Right after `make dev` the API may still be starting. Wait up to 60 seconds for readiness through
# the edge, and stop if it never comes (a check must never pass on a missing response).
for _ in $(seq 1 60); do
  curl -fsS -o /dev/null "$WEB/api/v1/ready" 2>/dev/null && break
  sleep 1
done
if ! curl -fsS -o /dev/null "$WEB/api/v1/ready" 2>/dev/null; then
  echo "The stack is not ready on $WEB after 60 seconds; see: docker compose ps -a and make logs" >&2
  exit 2
fi

spa="$(headers "$WEB/")"
check "SPA served (200)" '[[ "$spa" == HTTP/1.1\ 200* ]]'
for h in Content-Security-Policy Strict-Transport-Security X-Content-Type-Options X-Frame-Options \
         Referrer-Policy Permissions-Policy Cross-Origin-Opener-Policy; do
  check "SPA sends $h" 'has_header "$spa" "$h"'
done
check "nginx does not advertise its version" '! grep -qi "^server: nginx/" <<<"$spa"'

# Slice 6: the interface is a single-page app, so a reload on any page (a bookmark to
# /approvals, say) must get the app, with the same headers, not a 404.
deep=$(curl -sS -i "$WEB/approvals" || true)
check "deep link serves the app (reload on /approvals)" '[[ "$deep" == HTTP/1.1\ 200* ]] && grep -q "<div id=\"root\">" <<<"$deep"'
check "deep link keeps the Content-Security-Policy" 'has_header "$deep" Content-Security-Policy'

health="$(curl -s "$WEB/api/v1/health")"
check "health through the edge" '[[ "$health" == *"\"status\":\"ok\""* ]]'
ready="$(curl -s "$WEB/api/v1/ready")"
check "readiness through the edge (database reachable as the app role)" '[[ "$ready" == *"\"status\":\"ready\""* ]]'

api="$(headers "$WEB/api/v1/health")"
check "API response carries a correlation ID" 'has_header "$api" "X-Request-ID"'
check "API response is not cacheable" 'grep -qi "^cache-control: no-store" <<<"$api"'

bad_host="$(headers -H "Host: evil.example" "$API/api/v1/ready")"
check "unknown Host refused (400)" '[[ "$bad_host" == HTTP/1.1\ 400* ]]'
check "refusal still carries security headers" 'has_header "$bad_host" "X-Content-Type-Options"'

if command -v docker >/dev/null && [[ -n "$(docker compose ps -q db 2>/dev/null)" ]]; then
  # Read the actual bindings: `docker compose port` exits 0 for unpublished ports on Compose v5.
  check "database port not published on the host" \
    '! docker inspect -f "{{json .NetworkSettings.Ports}}" "$(docker compose ps -q db)" | grep -q HostPort'
else
  printf '  SKIP  %s\n' "database publication (no Compose stack running; checked under make dev)"
fi

if ((failures)); then
  echo "$failures check(s) failed"
  exit 1
fi
echo "All smoke checks passed"
