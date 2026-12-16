# shellcheck shell=bash
# Where the labs (Wazuh, Greenbone, and later ones) keep their data: Docker's own volumes on the
# internal disk (the default), or folders on another disk such as an external SSD
# (docs/runbooks/lab-storage.md, ADR-0018). Sourced by scripts/wazuh.sh, scripts/greenbone.sh and
# scripts/lab-storage.sh, from the repository root. Palisade Forged's own data never moves.
#
# The setting lives in lab/storage.env (written by make labs-storage), or in the environment:
#   PALISADE_LAB_DATA_DIR=/mnt/evo/palisade-labs
# Each lab's data volumes then become bind mounts of folders under <dir>/<lab>/<volume>. Socket
# volumes (runtime only) stay with Docker. A lab will not start unless <dir> is on a mounted disk
# other than the one holding /: an unplugged SSD must never make a lab start empty on the
# internal disk and fill it.

LAB_STORAGE_FILE="$PWD/lab/storage.env"
if [[ -z "${PALISADE_LAB_DATA_DIR:-}" && -f "$LAB_STORAGE_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$LAB_STORAGE_FILE"
fi
PALISADE_LAB_DATA_DIR="${PALISADE_LAB_DATA_DIR:-}"
PALISADE_LAB_DATA_DIR="${PALISADE_LAB_DATA_DIR%/}"
LAB_HELPER_IMAGE="${PALISADE_LAB_HELPER_IMAGE:-palisade-api}" # has cp, du and find; built by make dev

lab_storage_on() { [[ -n "$PALISADE_LAB_DATA_DIR" ]]; }

lab_storage_mount() { # the mount point that holds the data folder (nothing if it does not exist)
  [[ -d "$PALISADE_LAB_DATA_DIR" ]] || return 0
  findmnt -no TARGET -T "$PALISADE_LAB_DATA_DIR" 2>/dev/null || true
}

lab_storage_ready() { # the folder exists, and on a disk other than the one holding /
  lab_storage_on || return 1
  local target root
  target=$(lab_storage_mount)
  [[ -n "$target" ]] || return 1
  root=$(findmnt -no SOURCE -T / 2>/dev/null | sed 's/\[.*//')
  [[ "$target" != "/" && "$(findmnt -no SOURCE -T "$PALISADE_LAB_DATA_DIR" | sed 's/\[.*//')" != "$root" ]]
}

lab_fstab_target() { # the /etc/fstab mount point that holds the data folder (nothing if none)
  local target="" t
  while read -r t; do
    [[ "$PALISADE_LAB_DATA_DIR" == "$t" || "$PALISADE_LAB_DATA_DIR" == "$t"/* ]] && [[ ${#t} -gt ${#target} ]] && target=$t
  done < <(findmnt --fstab -no TARGET 2>/dev/null || true)
  [[ "$target" != "/" ]] && printf '%s\n' "$target"
  return 0
}

lab_disk_dropped() { # lab_disk_dropped <mount point> : mounted, but the disk behind it is gone
  # A USB disk that disconnects while mounted stays in the mount table: Linux marks an ext4
  # filesystem "shutdown", and every read fails with an I/O error. Either sign counts.
  local mount=${1:-}
  [[ -n "$mount" ]] || return 1
  findmnt -no OPTIONS "$mount" 2>/dev/null | tr ',' '\n' | grep -qx shutdown && return 0
  ! timeout 5 ls -A "$mount" >/dev/null 2>&1
}

lab_disk_dropped_help() { # what to do about a dropped disk (docs/runbooks/lab-storage.md)
  printf '  To recover (docs/runbooks/lab-storage.md, "If the disk drops"):\n' >&2
  printf '    1. make ssd-eject              stops the labs and clears the dead mount\n' >&2
  printf '       (power off any VM on the disk first: VBoxManage controlvm <name> poweroff)\n' >&2
  printf '    2. unplug the disk, wait 5 seconds, plug it back in\n' >&2
  printf '    3. lsblk -f                    find its device: sdb1, sdc1, ...\n' >&2
  printf '    4. sudo fsck.ext4 -f /dev/<device>   then: make ssd-mount\n' >&2
}

lab_storage_guard() { # lab_storage_guard <compose command> : refuse to start containers without the disk
  lab_storage_on || return 0
  case "${1:-}" in
    up | start | restart | run | create) ;;
    *) return 0 ;;
  esac
  local mount
  mount=$(lab_fstab_target)
  # A dropped disk can make the data folder itself unreadable, so look at its mount point first.
  if [[ -n "$mount" ]] && findmnt -no TARGET "$mount" >/dev/null 2>&1 && lab_disk_dropped "$mount"; then
    printf 'make: the disk at %s has dropped: it is still mounted, but it cannot be read.\n' "$mount" >&2
    lab_disk_dropped_help "$mount"
    exit 2
  fi
  lab_storage_ready || {
    printf 'make: the labs keep their data in %s, and that disk is not mounted.\n' "$PALISADE_LAB_DATA_DIR" >&2
    printf '  Plug the SSD in and run: make ssd-mount   (or move the data back: make labs-storage-internal)\n' >&2
    exit 2
  }
  mount=$(lab_storage_mount)
  if lab_disk_dropped "$mount"; then
    printf 'make: the disk at %s has dropped: it is still mounted, but it cannot be read.\n' "$mount" >&2
    lab_disk_dropped_help "$mount"
    exit 2
  fi
}

lab_helper() { # lab_helper <docker run args...> -- <shell command> : root, in the helper image
  docker image inspect "$LAB_HELPER_IMAGE" >/dev/null 2>&1 ||
    { printf 'make: the %s image is needed to move lab data: run make dev first\n' "$LAB_HELPER_IMAGE" >&2; exit 2; }
  local args=()
  while [[ "$1" != "--" ]]; do args+=("$1"); shift; done
  shift
  docker run --rm --user 0 --network none "${args[@]}" --entrypoint sh "$LAB_HELPER_IMAGE" -c "$1"
}

lab_volume_names() { # lab_volume_names <compose base args...> : the lab's own data volumes
  # Left out: sockets (runtime only), and external volumes, which belong to someone else (the
  # Wazuh lab mounts Palisade Forged's audit export: that is Palisade's data and never moves).
  docker compose "$@" config --format json 2>/dev/null | python3 -c '
import json
import sys
try:
    volumes = json.load(sys.stdin).get("volumes") or {}
except ValueError:
    sys.exit(0)
for key, spec in sorted(volumes.items()):
    spec = spec or {}
    if spec.get("external") or "socket" in key.lower():
        continue
    print(key)
'
}

lab_storage_override() { # lab_storage_override <lab> <override file> <compose base args...>
  # Writes (when missing or older than the lab's compose files or lab/storage.env) a compose file
  # that turns each data volume into a bind mount of <dir>/<lab>/<volume>. Prints its path.
  local lab=$1 file=$2
  shift 2
  local fresh=1 arg
  [[ -f "$file" ]] || fresh=0
  [[ ! -f "$LAB_STORAGE_FILE" || "$file" -nt "$LAB_STORAGE_FILE" ]] || fresh=0
  grep -qF "\"$PALISADE_LAB_DATA_DIR/$lab/" "$file" 2>/dev/null || fresh=0
  for arg in "$@"; do
    [[ "$arg" == *.yml || "$arg" == *.yaml ]] && [[ -f "$arg" && "$arg" -nt "$file" ]] && fresh=0
  done
  if ((fresh == 0)); then
    local volumes v base="$PALISADE_LAB_DATA_DIR/$lab"
    volumes=$(lab_volume_names "$@")
    [[ -n "$volumes" ]] || { printf 'make: could not list the %s lab volumes\n' "$lab" >&2; exit 2; }
    {
      printf '# Written by scripts/lib/lab-storage.sh: the %s lab keeps its data in %s\n' "$lab" "$base"
      printf 'volumes:\n'
      for v in $volumes; do
        printf '  %s:\n    driver: local\n    driver_opts:\n      type: none\n      o: bind\n      device: "%s/%s"\n' "$v" "$base" "$v"
      done
    } >"$file"
  fi
  printf '%s\n' "$file"
}

lab_storage_prepare() { # lab_storage_prepare <override file> : create missing volume folders
  # Owned by root, mode 755, as Docker creates a volume; an image's files are then copied into an
  # empty one on first use, as with any volume.
  local file=$1 devices=() d
  while IFS= read -r d; do
    [[ -d "$d" ]] || devices+=("$d")
  done < <(sed -n 's/^      device: "\(.*\)"$/\1/p' "$file")
  ((${#devices[@]})) || return 0
  local lab_dir
  lab_dir=$(dirname "${devices[0]}")
  mkdir -p "$lab_dir"
  local names=()
  for d in "${devices[@]}"; do names+=("$(basename "$d")"); done
  lab_helper -v "$lab_dir:/lab" -- "cd /lab && for v in ${names[*]}; do mkdir -p \"\$v\" && chown 0:0 \"\$v\" && chmod 755 \"\$v\"; done"
}

lab_storage_destroy() { # lab_storage_destroy <lab> : delete the lab's folder on the disk
  lab_storage_ready || return 0
  [[ -d "$PALISADE_LAB_DATA_DIR/$1" ]] || return 0
  lab_helper -v "$PALISADE_LAB_DATA_DIR:/labs" -- "rm -rf -- \"/labs/$1\""
}
