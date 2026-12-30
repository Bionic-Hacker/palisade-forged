#!/usr/bin/env bash
# Greenbone Community Edition (OpenVAS) beside Palisade Forged (docs/runbooks/greenbone-lab.md).
#
#   make greenbone          start it, create the read-only `palisade` observer and the scan-only
#                           `palisade-scanner` account (ADR-0023), print the login
#   make greenbone-login    print what to type into Palisade Forged again
#   make greenbone-wait     wait until the feed has loaded (a first start: 30 minutes to hours)
#   make greenbone-scan     scan Palisade's tools network (waits for the feed on a first start)
#   make greenbone-status   what is running, and the scan's progress
#   make greenbone-down     stop it (data kept)
#   make greenbone-destroy  stop it and delete its data, feed, certificate and lab passwords
#   scripts/greenbone.sh scanner-login   print the scan-only login for make scan-login
#   scripts/greenbone.sh fixture load|rescan|delete <name>   (or: fixture purge)
#                           the smoke test's imported report (a reserved test address only)
#
# It runs Greenbone's own compose file from a pinned commit, checked by SHA-256, with Palisade
# Forged's changes merged over it (lab/greenbone/compose.palisade.yml). The first start copies the
# vulnerability feed and loads it into Greenbone's database: 30 minutes to several hours, and about 50 GB of
# disk with its images (it checks first). Greenbone needs about 4 GB of memory while it runs (8 GB
# recommended); with the Wazuh lab beside it, about 8 GB. It checks before starting, rather than letting the machine swap.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 2
# shellcheck source=scripts/lib/lab-storage.sh
source "$PWD/scripts/lib/lab-storage.sh"

# Greenbone's docs repository, the commit and the file's SHA-256: a changed file is refused.
DOCS_COMMIT="6a18bf1b6fab80c2ee252dd726678647cc8fb0b6"
COMPOSE_SHA256="5b5117a7c200491de13bc7b79c97dc858c016c51017982d8f1de7ca077c1a868"
COMPOSE_URL="https://raw.githubusercontent.com/greenbone/docs/$DOCS_COMMIT/src/_static/compose.yaml"
LAB="$PWD/lab/greenbone"
UPSTREAM="$LAB/upstream"
STATE="$LAB/state"
PALISADE_USER="palisade"
SCANNER_USER="palisade-scanner"
SCANNER_ROLE="Palisade Scanner"
# What starting a scan needs, and nothing more (ADR-0023): no delete_*, no users, no scanners,
# no settings. modify_task is only for naming the Observer on its own tasks (gvmd ignores
# observers inside create_task).
SCANNER_COMMANDS="authenticate get_tasks get_targets get_configs get_scanners get_port_lists create_target create_task modify_task start_task stop_task"
SCAN_CONFIG="daba56c8-73ec-11df-a475-002264764cea" # Full and fast (Greenbone's feed)
PORT_LIST="33d0cd82-57c6-11e1-8ed1-406186ea4fc5"   # All IANA assigned TCP (Greenbone's feed)
SCANNER="08b69003-5fc2-4037-a479-93b440211c73"     # OpenVAS Default (built in)
TOOLS_SUBNET="172.30.90.0/24"                       # palisade-tools (docker-compose.yml)
TEST_HOST="192.0.2.10" # RFC 5737 TEST-NET-1: documentation only, never a real host
FIXTURE_CVE="CVE-2021-44228"
# A first feed load measured over six hours on a laptop disk (btrfs); GREENBONE_WAIT_HOURS overrides.
WAIT_LIMIT=$((${GREENBONE_WAIT_HOURS:-12} * 3600))

say() { printf '%s\n' "$*"; }
fail() { printf 'make greenbone: %s\n' "$*" >&2; exit 2; }
need() { command -v "$1" >/dev/null || fail "$1 is required${2:+: $2}"; }

compose() {
  local base=(-p palisade-greenbone --project-directory "$UPSTREAM" -f "$UPSTREAM/compose.yaml" -f "$LAB/compose.palisade.yml" --env-file "$STATE/greenbone.env")
  local extra=()
  if lab_storage_on; then
    # The lab keeps its data on another disk (scripts/lib/lab-storage.sh): never start without it.
    lab_storage_guard "${1:-}"
    mkdir -p "$STATE"
    local file
    file=$(lab_storage_override greenbone "$STATE/storage.override.yml" "${base[@]}")
    extra=(-f "$file")
    case "${1:-}" in up | start | restart | run | create) lab_storage_prepare "$file" ;; esac
  fi
  docker compose "${base[@]}" ${extra[@]+"${extra[@]}"} "$@"
}

NETWORK="palisade-greenbone_default"

clear_stale_network() {
  # With none of Greenbone's containers left, its network should be empty. A container that was
  # removed while its endpoint was being set up (a full disk, a killed daemon) can leave one
  # behind, and then nothing can join under that name again. Clear it before starting.
  docker network inspect "$NETWORK" >/dev/null 2>&1 || return 0
  [[ -z "$(compose ps -aq 2>/dev/null)" ]] || return 0
  local ep
  for ep in $(docker network inspect "$NETWORK" --format '{{range .Containers}}{{.Name}} {{end}}'); do
    say "Clearing a stale endpoint left on Greenbone's network: $ep"
    docker network disconnect -f "$NETWORK" "$ep" >/dev/null 2>&1 || true
  done
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
}

gvmd_running() { [[ -n "$(compose ps -q --status running gvmd 2>/dev/null)" ]]; }

need_gvmd() {
  gvmd_running || fail "Greenbone's manager is not running (make greenbone did not finish): make greenbone-status, then make greenbone"
}

memory_check() {
  [[ -r /proc/meminfo ]] || return 0
  local available wazuh=""
  available=$(awk '/MemAvailable/ {print int($2 / 1024)}' /proc/meminfo)
  if [[ -n "$(docker compose -p palisade-wazuh ps -q 2>/dev/null)" ]]; then wazuh=" (the Wazuh lab is running)"; fi
  if ((available < 4000)); then
    say "About ${available} MB of memory is free${wazuh}; Greenbone needs about 4000 MB (8000 recommended)."
    [[ -n "$wazuh" ]] && say "  Stop Wazuh first to run them one at a time:  make wazuh-down"
    say "  Or close other programs and run make greenbone again."
    say "  To start anyway (it may swap or fail): GREENBONE_SKIP_MEMORY_CHECK=1 make greenbone"
    [[ "${GREENBONE_SKIP_MEMORY_CHECK:-}" == "1" ]] || exit 2
  elif ((available < 8000)); then
    say "Note: about ${available} MB free${wazuh}. Greenbone runs in 4000 MB; scans are faster with 8000."
  fi
}

disk_free_mb() { # free space where the labs keep their data, in MB (nothing if unknown)
  # Never fails: a lookup that goes wrong means "unknown", and the checks then say so instead of
  # ending the script silently (seen on a btrfs subvolume a user cannot stat: df printed nothing).
  local root out
  if lab_storage_on; then
    root=$PALISADE_LAB_DATA_DIR # the labs' data lives there (scripts/lib/lab-storage.sh)
  else
    root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null) || root=""
  fi
  [[ -n "$root" ]] || root=/var/lib/docker
  out=$(df -Pm "$root" 2>/dev/null || df -Pm "$(dirname "$root")" 2>/dev/null || true)
  awk 'NR == 2 && $4 ~ /^[0-9]+$/ {print $4}' <<<"$out"
  return 0
}

disk_check() {
  # Measured on a first start: about 13 GB of images, 12 GB of copied SCAP data, and a database
  # past 20 GB while it loads, so about 50 GB in all; the disk must keep room for Palisade too.
  local free
  free=$(disk_free_mb)
  if [[ -z "$free" ]]; then
    say "Note: could not read the free disk space where Greenbone keeps its data; Greenbone needs about 50 GB on a first start."
    return 0
  fi
  if [[ ! -d "$STATE" ]] && ((free < 50000)); then
    say "About $((free / 1024)) GB free where Greenbone keeps its data; Greenbone needs about 50 GB free on a first start (13 GB of images, the rest its feed)."
    [[ "${GREENBONE_SKIP_DISK_CHECK:-}" == "1" ]] || exit 2
  fi
}

disk_guard() { # stop waiting, rather than let the disk fill
  local free
  free=$(disk_free_mb)
  [[ -n "$free" ]] || return 0
  ((free >= 5000)) ||
    fail "only about $free MB of disk is left where Greenbone keeps its data: make greenbone-down now, then free space (docs/runbooks/greenbone-lab.md, Troubleshooting)"
}

preflight() {
  need docker
  need curl
  need openssl
  need python3
  local version
  version=$(docker compose version --short 2>/dev/null | sed 's/^v//') || fail "Docker Compose v2 is required"
  python3 -c "import sys; v=tuple(int(x) for x in sys.argv[1].split('-')[0].split('.')[:3]); sys.exit(v < (2,24,4))" "$version" ||
    fail "Docker Compose 2.24.4 or later is required (found $version)"
  docker network inspect palisade-tools >/dev/null 2>&1 ||
    fail "start Palisade Forged first (make dev): Greenbone joins its palisade-tools network"
  memory_check
  disk_check
}

fetch_upstream() {
  mkdir -p "$UPSTREAM"
  if [[ ! -f "$UPSTREAM/compose.yaml" ]]; then
    say "Fetching Greenbone's official compose file (docs commit ${DOCS_COMMIT:0:12})..."
    curl -fsSL --proto '=https' --max-time 60 -o "$UPSTREAM/compose.yaml.part" "$COMPOSE_URL"
    mv "$UPSTREAM/compose.yaml.part" "$UPSTREAM/compose.yaml"
  fi
  local actual
  actual=$(sha256sum "$UPSTREAM/compose.yaml" | cut -d' ' -f1)
  [[ "$actual" == "$COMPOSE_SHA256" ]] ||
    fail "lab/greenbone/upstream/compose.yaml is not the pinned file (SHA-256 $actual). Run make greenbone-destroy, then make greenbone."
}

password() { python3 -c "import secrets; print(secrets.token_urlsafe(24))"; }

write_state() {
  umask 077
  mkdir -p "$STATE"
  chmod 700 "$STATE"
  if [[ ! -f "$STATE/greenbone.env" ]]; then
    {
      echo "# Generated by make greenbone. Lab secrets: keep this file private (it is git-ignored)."
      echo "GREENBONE_STATE=$STATE"
      echo "GREENBONE_WEB_PORT=9443"
      echo "GREENBONE_GMP_PORT=9390"
      echo "GREENBONE_ADMIN_PASSWORD=$(password)"
      echo "PALISADE_GREENBONE_PASSWORD=$(password)"
    } >"$STATE/greenbone.env"
  fi
  if [[ ! -f "$STATE/gmp.pem" ]]; then
    say "Making the GMP relay's certificate (Palisade Forged pins it)..."
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
      -subj "/CN=greenbone-gmp" -addext "subjectAltName=DNS:greenbone-gmp,DNS:localhost" \
      -keyout "$STATE/gmp.key" -out "$STATE/gmp.crt" 2>/dev/null
    cat "$STATE/gmp.crt" "$STATE/gmp.key" >"$STATE/gmp.pem"
    rm -f "$STATE/gmp.key"
    # Readable by the relay's unprivileged user inside its container. The directory above is
    # this user's only (700), so nobody else on the machine can reach the key.
    chmod 644 "$STATE/gmp.pem"
  fi
  # A lab set up before ADR-0023 has no scan-only account's password yet: add one.
  if ! grep -q '^PALISADE_SCANNER_PASSWORD=' "$STATE/greenbone.env"; then
    echo "PALISADE_SCANNER_PASSWORD=$(password)" >>"$STATE/greenbone.env"
  fi
  # shellcheck disable=SC1091  # generated just above
  source "$STATE/greenbone.env"
}

fingerprint() { openssl x509 -in "$STATE/gmp.crt" -noout -fingerprint -sha256 | cut -d= -f2; }

# One GMP session as admin over gvmd's own socket, inside its container: authenticate, then the
# given commands. Prints the responses wrapped in <r>...</r> so they parse as one document.
gmp_admin() {
  local xml=$1
  # shellcheck disable=SC1091
  source "$STATE/greenbone.env"
  local auth="<authenticate><credentials><username>admin</username><password>$GREENBONE_ADMIN_PASSWORD</password></credentials></authenticate>"
  printf '<r>'
  printf '%s%s' "$auth" "$xml" | compose exec -T gvmd socat -t 120 - UNIX-CONNECT:/run/gvmd/gvmd.sock
  printf '</r>'
}

# Read one value out of gmp_admin's output: the XPath-like path is ElementTree syntax.
xml_get() {
  python3 -c '
import sys
import xml.etree.ElementTree as ET  # the local gvmd this script started, not a remote input
root = ET.fromstring(sys.stdin.read())
node = root.find(sys.argv[1])
value = None if node is None else (node.get(sys.argv[2]) if len(sys.argv) > 2 else node.text)
print(value or "")
' "$@"
}

gmp_ok() {
  python3 -c '
import sys
import xml.etree.ElementTree as ET
root = ET.fromstring(sys.stdin.read())
if len(root) == 0:
    print("Greenbone gave no answer (is its manager running? make greenbone-status)", file=sys.stderr)
    sys.exit(1)
bad = [(c.tag, c.get("status"), c.get("status_text")) for c in root if not (c.get("status") or "").startswith("2")]
if bad:
    print("; ".join(f"{t} {s}: {x}" for t, s, x in bad), file=sys.stderr)
    sys.exit(1)
'
}

wait_for_gvmd() {
  say "Waiting for Greenbone's manager (a first start runs database migrations: a few minutes)..."
  for _ in $(seq 180); do
    if printf '<get_version/>' | compose exec -T gvmd socat -t 5 - UNIX-CONNECT:/run/gvmd/gvmd.sock 2>/dev/null |
      grep -q 'status="200"'; then
      return 0
    fi
    sleep 5
  done
  fail "Greenbone's manager did not answer in 15 minutes: make greenbone-status, and docker logs palisade-greenbone-gvmd-1"
}

ensure_observer() {
  # shellcheck disable=SC1091
  source "$STATE/greenbone.env"
  if compose exec -T -u gvmd gvmd gvmd --get-users 2>/dev/null | grep -qx "$PALISADE_USER"; then
    compose exec -T -u gvmd gvmd gvmd --user="$PALISADE_USER" --new-password="$PALISADE_GREENBONE_PASSWORD" >/dev/null
  else
    compose exec -T -u gvmd gvmd gvmd --create-user="$PALISADE_USER" \
      --password="$PALISADE_GREENBONE_PASSWORD" --role=Observer >/dev/null
  fi
  # The observer may read only what it is named an observer of, and change nothing. Greenbone's
  # reply to a sign-in names the user's role, so the check signs in as the observer itself: that
  # proves the password too. On a first start gvmd answers before its setup has finished, so the
  # check is retried for a few minutes before it gives up.
  local check="" role="" answer=""
  local auth="<authenticate><credentials><username>$PALISADE_USER</username><password>$PALISADE_GREENBONE_PASSWORD</password></credentials></authenticate>"
  for _ in $(seq 36); do
    check=$({ printf '<r>'; printf '%s' "$auth" | compose exec -T gvmd socat -t 30 - UNIX-CONNECT:/run/gvmd/gvmd.sock; printf '</r>'; } 2>/dev/null) || check=""
    role=$(xml_get './authenticate_response/role' <<<"$check" 2>/dev/null) || role=""
    [[ "$role" == "Observer" ]] && break
    sleep 5
  done
  if [[ "$role" != "Observer" ]]; then
    answer=$(gmp_ok <<<"$check" 2>&1 >/dev/null) || true
    [[ -n "$answer" ]] && fail "the $PALISADE_USER user could not sign in to Greenbone; it answered: $answer"
    [[ -z "$role" ]] && fail "Greenbone did not answer the $PALISADE_USER user's sign-in: make greenbone-status, docker logs palisade-greenbone-gvmd-1"
    fail "the $PALISADE_USER user has the role '$role', not Observer: remove it in Greenbone, then make greenbone"
  fi
  say "  the $PALISADE_USER user is an Observer: it reads the scans it is named on, nothing else"
}

scanner_create() { # scanner_create <role id> : made over GMP as admin, the role attached by id
  local out
  # (gvmd --create-user without a built-in role would make an administrator.)
  out=$(gmp_admin "<create_user><name>$SCANNER_USER</name><password>$PALISADE_SCANNER_PASSWORD</password><role id=\"$1\"/><comment>Palisade Forged: scans inside approved scopes (ADR-0023)</comment></create_user>")
  gmp_ok <<<"$out" || fail "could not create the $SCANNER_USER user: $(gmp_ok <<<"$out" 2>&1)"
}

SCANNER_PROOF=""
scanner_proven() { # scanner_proven <tries> : can it sign in, read its tasks, and not list users?
  # gvmd's answer to a sign-in names only its built-in role types (Admin, Observer, User), so a
  # custom role reads as empty there: the proof is what the account can do.
  local auth="<authenticate><credentials><username>$SCANNER_USER</username><password>$PALISADE_SCANNER_PASSWORD</password></credentials></authenticate>"
  local check answer
  for _ in $(seq "$1"); do
    check=$({ printf '<r>'; printf '%s<get_tasks/><get_users/>' "$auth" | compose exec -T gvmd socat -t 30 - UNIX-CONNECT:/run/gvmd/gvmd.sock; printf '</r>'; } 2>/dev/null) || check=""
    answer=$(xml_get './authenticate_response' status <<<"$check" 2>/dev/null) || answer=""
    if [[ "$answer" != 2* ]]; then
      SCANNER_PROOF="it could not sign in (Greenbone answered ${answer:-nothing})"
    elif [[ "$(xml_get './authenticate_response/role' <<<"$check" 2>/dev/null)" == *[Aa]dmin* ]]; then
      SCANNER_PROOF="it signs in as an administrator"
      return 1
    elif answer=$(xml_get './get_tasks_response' status <<<"$check" 2>/dev/null) && [[ "$answer" != 2* ]]; then
      SCANNER_PROOF="it cannot read its tasks (Greenbone answered ${answer:-nothing})"
    elif answer=$(xml_get './get_users_response' status <<<"$check" 2>/dev/null) && [[ "$answer" == 2* ]]; then
      SCANNER_PROOF="it can list Greenbone's users: its role allows more than scanning"
      return 1
    else
      SCANNER_PROOF=""
      return 0
    fi
    [[ "$1" -gt 1 ]] && sleep 5
  done
  return 1
}

FEED_SHARES=( # <permission> <resource type> <id>: what a scan uses from the feed or the built-ins
  "get_port_lists port_list $PORT_LIST"
  "get_configs config $SCAN_CONFIG"
  "get_scanners scanner $SCANNER"
)

has_permission() { # has_permission <name> <role id> <resource id> : reads the permissions XML on stdin
  python3 -c '
import sys
import xml.etree.ElementTree as ET  # the local gvmd this script started
name, subject, resource = sys.argv[1:4]
root = ET.fromstring(sys.stdin.read())
for p in root.iter("permission"):
    s, r = p.find("subject"), p.find("resource")
    if p.findtext("name") == name and s is not None and s.get("id") == subject and r is not None and r.get("id") == resource:
        sys.exit(0)
sys.exit(1)
' "$@"
}

share_feed() { # share_feed <role id> : let the role find the port list, scan config and scanner
  # gvmd's command permissions say what a role may call; they do not show it objects it does not
  # own. The feed's port list and scan configuration belong to the feed's owner, so the role is
  # given each object by id (measured on gvmd 26.45: without this, create_target answers 404,
  # "Failed to find port_list"). Nothing broader: no other port list, config or scanner.
  local role=$1 share name type id perms out
  perms=$(gmp_admin '<get_permissions filter="rows=-1"/>')
  for share in "${FEED_SHARES[@]}"; do
    read -r name type id <<<"$share"
    has_permission "$name" "$role" "$id" <<<"$perms" && continue
    out=$(gmp_admin "<create_permission><name>$name</name><subject id=\"$role\"><type>role</type></subject><resource id=\"$id\"><type>$type</type></resource><comment>Palisade Forged: the scan-only account uses this $type</comment></create_permission>")
    gmp_ok <<<"$out" || fail "could not share the $type $id with the $SCANNER_ROLE role: $(gmp_ok <<<"$out" 2>&1)"
  done
}

scanner_sees_feed() { # signed in as the scan-only account: can it find all three?
  # shellcheck disable=SC1091
  source "$STATE/greenbone.env"
  local auth="<authenticate><credentials><username>$SCANNER_USER</username><password>$PALISADE_SCANNER_PASSWORD</password></credentials></authenticate>"
  local check
  check=$({ printf '<r>'; printf '%s<get_port_lists port_list_id="%s"/><get_configs config_id="%s"/><get_scanners scanner_id="%s"/>' "$auth" "$PORT_LIST" "$SCAN_CONFIG" "$SCANNER" | compose exec -T gvmd socat -t 30 - UNIX-CONNECT:/run/gvmd/gvmd.sock; printf '</r>'; } 2>/dev/null) || return 1
  gmp_ok <<<"$check" >/dev/null 2>&1
}

ensure_scanner_feed() { # once the feed has loaded: share it with the role, and prove it
  local role
  role=$(gmp_admin '<get_roles filter="rows=-1"/>' | named_id role "$SCANNER_ROLE")
  [[ -n "$role" ]] || fail "the $SCANNER_ROLE role is missing: make greenbone"
  share_feed "$role"
  scanner_sees_feed || fail "the $SCANNER_USER user still cannot find the port list, scan configuration or scanner it scans with: docker logs palisade-greenbone-gvmd-1"
  say "  the $SCANNER_USER user can use the port list, scan configuration and scanner a scan needs"
}

ensure_scanner() {
  # The scan-only account (ADR-0023): a Greenbone role holding only the commands a scan needs,
  # and one user with that role. Palisade's worker alone holds its login (make scan-login).
  # shellcheck disable=SC1091
  source "$STATE/greenbone.env"
  local role out command
  # Looked up by exact name over the whole list: gvmd's name filter has not matched reliably here.
  role=$(gmp_admin '<get_roles filter="rows=-1"/>' | named_id role "$SCANNER_ROLE")
  if [[ -z "$role" ]]; then
    out=$(gmp_admin "<create_role><name>$SCANNER_ROLE</name><comment>Palisade Forged: start scans inside an approved scope, nothing else</comment></create_role>")
    gmp_ok <<<"$out" || fail "could not create the $SCANNER_ROLE role"
    role=$(xml_get './/create_role_response' id <<<"$out")
    for command in $SCANNER_COMMANDS; do
      out=$(gmp_admin "<create_permission><name>$command</name><subject id=\"$role\"><type>role</type></subject><comment>Palisade Forged scan-only account</comment></create_permission>")
      gmp_ok <<<"$out" || fail "could not give the $SCANNER_ROLE role $command"
    done
  fi
  if compose exec -T -u gvmd gvmd gvmd --get-users 2>/dev/null | grep -qx "$SCANNER_USER"; then
    compose exec -T -u gvmd gvmd gvmd --user="$SCANNER_USER" --new-password="$PALISADE_SCANNER_PASSWORD" >/dev/null
    if ! scanner_proven 1; then
      # An account from before this check (or made by hand) that cannot do what a scan needs:
      # removed, with anything it owned handed to admin, and made again below.
      compose exec -T -u gvmd gvmd gvmd --delete-user="$SCANNER_USER" --inheritor=admin >/dev/null
      say "  remade the $SCANNER_USER user: it could not do what a scan needs ($SCANNER_PROOF)"
      scanner_create "$role"
    fi
  else
    scanner_create "$role"
  fi
  scanner_proven 12 || fail "the $SCANNER_USER user is not ready to scan: $SCANNER_PROOF"
  say "  the $SCANNER_USER user can start and stop its own scans, nothing else (make scan-login stores it for the worker)"
  if feed_ready; then
    ensure_scanner_feed
  else
    say "  the feed is still loading: make greenbone-wait shares its port list and scan configuration with $SCANNER_USER once it has"
  fi
}

feed_ready() {
  local out
  out=$(gmp_admin "<get_configs config_id=\"$SCAN_CONFIG\"/><get_port_lists port_list_id=\"$PORT_LIST\"/>") || return 1
  gmp_ok <<<"$out" 2>/dev/null
}

# Real Greenbone tests for the fixture's CVE (Log4Shell), as Greenbone's own CVE record listed
# them on this lab. The record itself is not read at run time: on gvmd 26.43,
# <get_info type="cve" details="1"> aborts the request (measured), so each test is read directly.
FIXTURE_TESTS=(
  1.3.6.1.4.1.25623.1.0.148697 # Apache Archiva < 2.2.6 Log4j (Log4Shell) - Active Check
  1.3.6.1.4.1.25623.1.0.147378 # Apache Archiva < 2.2.6 Log4j (Log4Shell) - Version Check
  1.3.6.1.4.1.25623.1.0.147359 # Apache JSPWiki 2.11.0 Log4j RCE (Log4Shell) - Active Check
  1.3.6.1.4.1.25623.1.0.113858 # Apache Log4j 2.0.x (HTTP Web Dirs, Log4Shell) - Active Check
  1.3.6.1.4.1.25623.1.0.117823 # Apache Log4j 2.0.x (HTTP Web Root, Log4Shell) - Active Check
  1.3.6.1.4.1.25623.1.0.117822 # Apache Log4j 2.0.x (Linux/Unix, Log4Shell) - Version Check
)
FIXTURE_OID=""   # after fixture_test: a test gvmd sends with the CVE, or nothing
FIXTURE_STATE="" # after fixture_test: ok, stale (tests sent without CVEs), missing, or no-answer

test_carries_cve() { # test_carries_cve <oid> : 0 if gvmd sends it with the CVE, 1 if without, 2 no answer
  gmp_admin "<get_info type=\"nvt\" info_id=\"$1\" details=\"1\"/>" 2>/dev/null | python3 -c '
import sys
import xml.etree.ElementTree as ET  # the local gvmd this script started, not a remote input
want = sys.argv[1].upper()
try:
    root = ET.fromstring(sys.stdin.read())
except ET.ParseError:
    sys.exit(2)
answer = root.find("get_info_response")
if answer is None or not (answer.get("status") or "").startswith("2"):
    sys.exit(2 if answer is None else 3)
if root.find(".//info/nvt") is None:
    sys.exit(3)
ok = any((r.get("type") or "").lower() == "cve" and (r.get("id") or "").upper() == want for r in root.iter("ref"))
sys.exit(0 if ok else 1)
' "$FIXTURE_CVE"
}

fixture_test() { # sets FIXTURE_OID to a test gvmd sends with the fixture's CVE, and FIXTURE_STATE
  # gvmd sends a test's references from an in-memory cache. On a first start that cache can
  # still describe the empty feed after the tests have loaded (measured on gvmd 26.43): each test
  # then comes without its CVE references. So the check reads each test as Palisade will.
  local oid rc stale=0 answered=0
  FIXTURE_OID=""
  for oid in "${FIXTURE_TESTS[@]}"; do
    test_carries_cve "$oid"
    rc=$?
    case $rc in
      0) FIXTURE_STATE=ok; FIXTURE_OID=$oid; return 0 ;;
      1) stale=1; answered=1 ;;
      3) answered=1 ;; # this test is not in the feed (yet)
    esac
  done
  if ((stale)); then FIXTURE_STATE=stale
  elif ((answered)); then FIXTURE_STATE=missing
  else FIXTURE_STATE=no-answer
  fi
  return 0
}

refresh_gvmd() { # restart gvmd, which rebuilds its cache of tests from the database
  say "Greenbone has loaded its tests, but its manager is still sending them without their CVE references (a stale cache after a first load). Restarting the manager once to rebuild it..."
  compose restart gvmd >/dev/null
  wait_for_gvmd
}

tests_loaded() { # how many of Greenbone's tests are in its database so far
  gmp_admin '<get_nvt_families/>' 2>/dev/null | python3 -c '
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.fromstring(sys.stdin.read())
except ET.ParseError:
    print(0)
    sys.exit()
print(sum(int(f.findtext("max_nvt_count") or 0) for f in root.iter("family")))
'
}

feed_state() {
  fixture_test
  if feed_ready && [[ -n "$FIXTURE_OID" ]]; then
    say "Feed: loaded (scan configuration, port lists and Greenbone's tests): make greenbone-scan and make smoke-greenbone can run"
  else
    say "Feed: still loading, $(tests_loaded) tests so far (a first start takes 30 minutes to several hours): make greenbone-wait waits for it"
  fi
}

wait_for_tests() {
  local waited=0
  wait_for_feed
  local refreshed=0
  while true; do
    fixture_test
    [[ -n "$FIXTURE_OID" ]] && break
    need_gvmd
    disk_guard
    [[ "$FIXTURE_STATE" == "no-answer" ]] &&
      fail "Greenbone's manager gave no answer when asked for a test (did it abort? docker logs palisade-greenbone-gvmd-1)"
    if ((refreshed == 0)) && [[ "$FIXTURE_STATE" == "stale" ]]; then
      refresh_gvmd
      refreshed=1
      continue
    fi
    if ((waited == 0)); then
      say "Greenbone is still loading its tests (after the CVE data, usually under an hour). Waiting; Ctrl-C is safe."
    fi
    sleep 30
    waited=$((waited + 30))
    ((waited % 300 == 0)) && say "  still loading after $((waited / 60)) minutes: $(tests_loaded) tests so far..."
    ((waited < WAIT_LIMIT)) || fail "no test for $FIXTURE_CVE after $((WAIT_LIMIT / 3600)) hours ($(tests_loaded) tests loaded): docker logs palisade-greenbone-gvmd-1"
  done
  say "Greenbone's feed is loaded."
}

wait_for_feed() {
  local waited=0
  until feed_ready; do
    need_gvmd
    disk_guard
    if ((waited == 0)); then
      say "Greenbone is still loading its feed (a first start takes 30 minutes to several hours, depending on the disk). Waiting; Ctrl-C is safe."
    fi
    sleep 30
    waited=$((waited + 30))
    ((waited % 300 == 0)) && say "  still loading after $((waited / 60)) minutes: $(tests_loaded) tests so far..."
    ((waited < WAIT_LIMIT)) || fail "the feed did not load in $((WAIT_LIMIT / 3600)) hours: docker logs palisade-greenbone-gvmd-1"
  done
}

gmp_observer() { # gmp_observer <xml> : the same as gmp_admin, signed in as the Observer
  local xml=$1
  # shellcheck disable=SC1091
  source "$STATE/greenbone.env"
  local auth="<authenticate><credentials><username>$PALISADE_USER</username><password>$PALISADE_GREENBONE_PASSWORD</password></credentials></authenticate>"
  printf '<r>'
  printf '%s%s' "$auth" "$xml" | compose exec -T gvmd socat -t 120 - UNIX-CONNECT:/run/gvmd/gvmd.sock
  printf '</r>'
}

observer_sees() { # observer_sees <task id> : true if the Observer can read the task
  gmp_observer "<get_tasks task_id=\"$1\"/>" 2>/dev/null | gmp_ok 2>/dev/null
}

share_with_observer() { # share_with_observer <task id> : let the Observer read this task and its reports
  # gvmd ignores <observers> inside create_task (measured on 26.43), so it is set afterwards, and
  # the result is checked by signing in as the Observer rather than trusted.
  local task=$1 out user
  observer_sees "$task" && return 0
  out=$(gmp_admin "<modify_task task_id=\"$task\"><observers>$PALISADE_USER</observers></modify_task>")
  gmp_ok <<<"$out" || fail "could not name $PALISADE_USER as an observer of task $task"
  observer_sees "$task" && return 0
  # Naming an observer is a read permission on the task; grant it directly if the name did not take.
  user=$(find_id "<get_users filter=\"name=$PALISADE_USER\"/>" './/user')
  [[ -n "$user" ]] || fail "Greenbone has no $PALISADE_USER user: make greenbone"
  out=$(gmp_admin "<create_permission><name>get_tasks</name><subject id=\"$user\"><type>user</type></subject><resource id=\"$task\"><type>task</type></resource><comment>Palisade Forged: the Observer reads this task</comment></create_permission>")
  gmp_ok <<<"$out" || fail "could not let $PALISADE_USER read task $task"
  observer_sees "$task" || fail "$PALISADE_USER still cannot see task $task after it was shared: docker logs palisade-greenbone-gvmd-1"
}

named_id() { # named_id <element> <exact name> : the id of the one whose <name> is exactly that
  python3 -c '
import sys
import xml.etree.ElementTree as ET  # the local gvmd this script started
root = ET.fromstring(sys.stdin.read())
print(next((e.get("id") or "" for e in root.iter(sys.argv[1]) if e.findtext("name") == sys.argv[2]), ""))
' "$@"
}

find_id() { # find_id <get command> <path> : the id of the first match, or nothing
  gmp_admin "$1" | xml_get "$2" id
}

scan() {
  wait_for_feed
  local target task out
  target=$(find_id '<get_targets filter="name=&quot;Palisade tools network&quot;"/>' './/target')
  if [[ -z "$target" ]]; then
    out=$(gmp_admin "<create_target><name>Palisade tools network</name><hosts>$TOOLS_SUBNET</hosts><port_list id=\"$PORT_LIST\"/><comment>Palisade Forged lab: what its tools network holds</comment></create_target>")
    gmp_ok <<<"$out" || fail "could not create the scan target"
    target=$(xml_get './/create_target_response' id <<<"$out")
  fi
  task=$(find_id '<get_tasks filter="name=&quot;Palisade lab scan&quot;"/>' './/task')
  if [[ -z "$task" ]]; then
    out=$(gmp_admin "<create_task><name>Palisade lab scan</name><config id=\"$SCAN_CONFIG\"/><target id=\"$target\"/><scanner id=\"$SCANNER\"/></create_task>")
    gmp_ok <<<"$out" || fail "could not create the scan task"
    task=$(xml_get './/create_task_response' id <<<"$out")
  fi
  share_with_observer "$task"
  out=$(gmp_admin "<start_task task_id=\"$task\"/>")
  gmp_ok <<<"$out" || fail "could not start the scan (is it already running? make greenbone-status)"
  say "Scanning $TOOLS_SUBNET (Full and fast). It takes 20 to 60 minutes; make greenbone-status shows progress."
  say "When it is done, Sync scan results on Palisade's Integrations page (the worker also syncs on its own)."
}

show_tasks() { # show_tasks <empty message> : prints the tasks in a get_tasks answer on stdin
  python3 -c '
import sys
import xml.etree.ElementTree as ET  # the local gvmd this script started
root = ET.fromstring(sys.stdin.read())
tasks = root.findall(".//task")
if not tasks:
    print("  " + sys.argv[1])
for t in tasks:
    name = t.findtext("name")
    status = t.findtext("status")
    pct = t.findtext("progress")
    last = t.find("last_report/report")
    when = last.findtext("scan_end") if last is not None else None
    print(f"  {name}: {status}" + (f" ({pct}%)" if status == "Running" else "") + (f", last finished {when}" if when else ""))
' "$1"
}

progress() {
  local out auth
  out=$(gmp_admin '<get_tasks filter="rows=-1"/>' 2>/dev/null) || { say "Greenbone's manager is not answering."; return; }
  say "Greenbone's own scans (admin):"
  show_tasks "none yet: make greenbone-scan" <<<"$out"
  # Palisade's scans belong to the scan-only account, which admin cannot see; list them as it.
  grep -q '^PALISADE_SCANNER_PASSWORD=' "$STATE/greenbone.env" 2>/dev/null || return 0
  # shellcheck disable=SC1091
  source "$STATE/greenbone.env"
  auth="<authenticate><credentials><username>$SCANNER_USER</username><password>$PALISADE_SCANNER_PASSWORD</password></credentials></authenticate>"
  out=$({ printf '<r>'; printf '%s<get_tasks filter="rows=-1"/>' "$auth" | compose exec -T gvmd socat -t 30 - UNIX-CONNECT:/run/gvmd/gvmd.sock; printf '</r>'; } 2>/dev/null) || { say "The $SCANNER_USER account could not sign in to list Palisade's scans."; return; }
  say "Palisade's scans ($SCANNER_USER):"
  show_tasks "none yet: queue one on Palisade's Scans page" <<<"$out"
}

# --- the smoke test's fixture: a report imported into a container task -----------------------

fixture_report() { # fixture_report <with the finding: yes|no> <nvt oid>
  local with=$1 oid=$2 now result=""
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if [[ "$with" == "yes" ]]; then
    result="<result><name>Palisade fixture</name><host>$TEST_HOST<hostname>smoke-fixture</hostname></host><port>8080/tcp</port><nvt oid=\"$oid\"/><severity>10.0</severity><threat>High</threat><qod><value>80</value><type>remote_banner</type></qod><description>Imported by the smoke test: not a real finding.</description></result>"
  fi
  # The shape get_reports returns in Greenbone's XML report format, which create_report imports.
  printf '<report format_id="a994b278-1f62-11e1-96ac-406186ea4fc5"><report id="%s"><scan_run_status>Done</scan_run_status><scan_start>%s</scan_start><scan_end>%s</scan_end><host><ip>%s</ip><start>%s</start><end>%s</end></host><results>%s</results></report></report>' \
    "$(python3 -c 'import uuid; print(uuid.uuid4())')" "$now" "$now" "$TEST_HOST" "$now" "$now" "$result"
}

wait_for_import() { # wait_for_import <task id> <report id> : until gvmd has finished importing
  # gvmd imports a report in the background: until it finishes, the task is Running and the
  # report is its current one, not its last finished one (measured on 26.43). Palisade reads
  # only finished reports, so the fixture is not ready until the import is done.
  local task=$1 report=$2 out last status
  for _ in $(seq 60); do
    out=$(gmp_admin "<get_tasks task_id=\"$task\"/>" 2>/dev/null) || out=""
    last=$(xml_get './/task/last_report/report' id <<<"$out" 2>/dev/null) || last=""
    status=$(xml_get './/task/status' <<<"$out" 2>/dev/null) || status=""
    [[ "$last" == "$report" && "$status" == "Done" ]] && return 0
    sleep 3
  done
  fail "Greenbone had not finished importing report $report after 3 minutes (task status: ${status:-unknown})"
}

delete_fixture_task() { # delete_fixture_task <task id> <name> : delete it, and check it is gone
  # gvmd will not delete a task while a report import is still running, though it may answer OK,
  # so wait for the task to settle, delete it, and look again.
  local task=$1 name=$2 out status
  for _ in $(seq 60); do
    status=$(gmp_admin "<get_tasks task_id=\"$task\"/>" 2>/dev/null | xml_get './/task/status' 2>/dev/null) || status=""
    [[ "$status" == "Running" || "$status" == "Requested" || "$status" == "Queued" ]] || break
    sleep 3
  done
  out=$(gmp_admin "<delete_task task_id=\"$task\" ultimate=\"1\"/>")
  gmp_ok <<<"$out" || fail "could not delete $name"
  for _ in $(seq 20); do
    [[ -z "$(find_id "<get_tasks task_id=\"$task\"/>" './/task' 2>/dev/null)" ]] && { say "$name: deleted"; return 0; }
    sleep 3
  done
  fail "$name is still there after it was deleted: delete it in Greenbone's web interface (Scans > Tasks)"
}

purge_fixtures() { # delete every smoke-test fixture task, e.g. ones a failed run left behind
  local ids id
  ids=$(gmp_admin '<get_tasks filter="name~palisade-fixture- rows=-1"/>' | python3 -c '
import sys
import xml.etree.ElementTree as ET
root = ET.fromstring(sys.stdin.read())
for t in root.iter("task"):
    name = t.findtext("name") or ""
    if t.get("id") and name.startswith("palisade-fixture-"):
        print(t.get("id"), name)
')
  [[ -n "$ids" ]] || { say "No fixture tasks left over."; return 0; }
  while read -r id name; do
    delete_fixture_task "$id" "$name"
  done <<<"$ids"
}

fixture() {
  local action=${1:-} name=${2:-} out task oid
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || fail "fixture names are lower-case letters, digits and dashes"
  local task_name="palisade-fixture-$name"
  task=$(find_id "<get_tasks filter=\"name=&quot;$task_name&quot;\"/>" './/task')
  case "$action" in
    load | rescan)
      # A real Greenbone test that names the CVE, from this lab's own feed.
      fixture_test
      oid=$FIXTURE_OID
      if [[ -z "$oid" ]]; then
        case "$FIXTURE_STATE" in
          stale) fail "Greenbone sends its tests without their CVE references (a stale cache after a first load): make greenbone-wait refreshes it, then run this again" ;;
          no-answer) fail "Greenbone's manager gave no answer when asked for a test (did it abort? docker logs palisade-greenbone-gvmd-1)" ;;
          *) fail "Greenbone's feed is still loading (no test for $FIXTURE_CVE yet): make greenbone-wait, then run this again" ;;
        esac
      fi
      if [[ -z "$task" ]]; then
        out=$(gmp_admin "<create_task><name>$task_name</name><target id=\"0\"/><comment>Smoke test fixture: imported, never scanned</comment></create_task>")
        gmp_ok <<<"$out" || fail "could not create the fixture's container task"
        task=$(xml_get './/create_task_response' id <<<"$out")
      fi
      share_with_observer "$task"
      local with=yes
      [[ "$action" == "rescan" ]] && with=no
      out=$(gmp_admin "<create_report><task id=\"$task\"/>$(fixture_report "$with" "$oid")</create_report>")
      gmp_ok <<<"$out" || fail "Greenbone refused the fixture report"
      wait_for_import "$task" "$(xml_get './/create_report_response' id <<<"$out")"
      say "$task_name: $([[ $with == yes ]] && echo "$FIXTURE_CVE on $TEST_HOST, 8080/tcp (test $oid)" || echo "$TEST_HOST scanned again, nothing found")"
      ;;
    delete)
      [[ -z "$task" ]] && { say "$task_name: nothing to delete"; return; }
      delete_fixture_task "$task" "$task_name"
      ;;
    *) fail "fixture load|rescan|delete <name>" ;;
  esac
}

login() {
  # shellcheck disable=SC1091
  source "$STATE/greenbone.env"
  cat <<EOF

Greenbone Community Edition is running.

  Web interface (this machine only)  https://localhost:${GREENBONE_WEB_PORT:-9443} (its own certificate: accept it once)
                                     user admin, password $GREENBONE_ADMIN_PASSWORD

In Palisade Forged: Integrations > Register a tool
  Tool            Greenbone OpenVAS
  Mode            Live
  Server address  https://greenbone-gmp:9390
  Username        $PALISADE_USER        (Greenbone's built-in Observer role)
  Password        $PALISADE_GREENBONE_PASSWORD

Then on the new integration: Certificate > Read the server's certificate.
Trust it only if its SHA-256 is exactly:
  $(fingerprint)
Then Check health. To have something to import, run a scan: make greenbone-scan
To let Palisade start scans itself (ADR-0023): make scan-key, then
  make scan-login INTEGRATION="<the integration's name>"   (the scan-only palisade-scanner)
(a first start loads the feed for 30 minutes to several hours before the scan can begin).
EOF
}

case "${1:-up}" in
  up)
    preflight
    fetch_upstream
    write_state
    say "Starting Greenbone (manager, scanner, feed, web interface, and the GMP relay)..."
    clear_stale_network
    compose up -d --quiet-pull
    wait_for_gvmd
    say "Creating the read-only observer and the scan-only account..."
    ensure_observer
    ensure_scanner
    login
    ;;
  login)
    [[ -f "$STATE/greenbone.env" ]] || fail "Greenbone has not been set up here yet: make greenbone"
    login
    ;;
  scanner-login)
    # For make scan-login: one line, username:password, on standard output only.
    [[ -f "$STATE/greenbone.env" ]] || fail "Greenbone has not been set up here yet: make greenbone"
    grep -q '^PALISADE_SCANNER_PASSWORD=' "$STATE/greenbone.env" || fail "this lab has no scan-only account yet: make greenbone"
    # shellcheck disable=SC1091
    source "$STATE/greenbone.env"
    printf '%s:%s\n' "$SCANNER_USER" "$PALISADE_SCANNER_PASSWORD"
    ;;
  fingerprint)
    [[ -f "$STATE/gmp.crt" ]] || fail "Greenbone has not been set up here yet: make greenbone"
    fingerprint
    ;;
  wait)
    [[ -f "$STATE/greenbone.env" ]] || fail "Greenbone has not been set up here yet: make greenbone"
    wait_for_tests
    ensure_scanner_feed
    ;;
  scan)
    [[ -f "$STATE/greenbone.env" ]] || fail "Greenbone has not been set up here yet: make greenbone"
    scan
    ;;
  fixture)
    [[ -f "$STATE/greenbone.env" ]] || fail "Greenbone has not been set up here yet: make greenbone"
    shift
    [[ "${1:-}" == "purge" ]] && { purge_fixtures; exit 0; }
    fixture "$@"
    ;;
  status)
    [[ -f "$STATE/greenbone.env" ]] || { say "Greenbone is not set up here (make greenbone)."; exit 0; }
    compose ps --format 'table {{.Service}}\t{{.Status}}'
    feed_state
    free=$(disk_free_mb)
    [[ -n "$free" ]] && say "Disk: about $((free / 1024)) GB free where Greenbone keeps its data"
    progress
    ;;
  down)
    [[ -f "$STATE/greenbone.env" ]] || exit 0
    compose down
    clear_stale_network
    say "Greenbone stopped; its data and feed are kept. make greenbone starts it again."
    ;;
  destroy)
    if [[ -f "$STATE/greenbone.env" ]]; then
      if [[ "${GREENBONE_DESTROY_CONFIRM:-}" != "yes" ]]; then
        read -r -p "Delete Greenbone's data, feed, certificate and lab passwords? Type 'destroy': " answer
        [[ "$answer" == "destroy" ]] || { say "Cancelled."; exit 1; }
      fi
      compose down -v --remove-orphans
      lab_storage_destroy greenbone
    fi
    rm -rf "$STATE" "$UPSTREAM"
    say "Greenbone removed."
    ;;
  *)
    sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
