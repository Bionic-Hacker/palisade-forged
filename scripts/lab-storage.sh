#!/usr/bin/env bash
# Where the labs keep their data, and whether the disk holding it can be unplugged
# (docs/runbooks/lab-storage.md, ADR-0018). Palisade Forged's own data never moves.
#
#   make labs-storage DIR=/mnt/evo/palisade-labs   move the labs' data there and keep it there
#   make labs-storage-internal                     move it back into Docker's own volumes
#   make labs-storage-status                       where it is, and how much
#   make ssd-check                                 is anything using that disk? safe to unplug?
#   make ssd-eject                                 stop the labs using it, unmount, power it off
#   make ssd-mount                                 mount it again after plugging it back in
#   make ssd-stable-mode                           put its USB adapter in the stable mode (unmounted)
set -euo pipefail
cd "$(dirname "$0")/.." || exit 2
# shellcheck source=scripts/lib/lab-storage.sh
source "$PWD/scripts/lib/lab-storage.sh"

LABS=(wazuh greenbone)

say() { printf '%s\n' "$*"; }
fail() { printf 'make: %s\n' "$*" >&2; exit 2; }

lab_project() { printf 'palisade-%s\n' "$1"; }

lab_running() { # lab_running <lab> : any of its containers running?
  [[ -n "$(docker ps -q --filter "label=com.docker.compose.project=$(lab_project "$1")" 2>/dev/null || true)" ]]
}

lab_stop() { # lab_stop <lab> : stop it the lab's own way (data kept)
  lab_running "$1" || return 0
  say "Stopping the $1 lab (its data is kept)..."
  "./scripts/$1.sh" down >/dev/null
}

lab_volumes() { # lab_volumes <lab> : its Docker volumes, as "<volume> <key>" lines, sockets left out
  local project prefix v
  project=$(lab_project "$1")
  prefix="${project}_"
  while IFS= read -r v; do
    [[ -n "$v" && "$v" == "$prefix"* ]] || continue
    [[ "${v,,}" == *socket* ]] && continue
    printf '%s %s\n' "$v" "${v#"$prefix"}"
  done < <(docker volume ls -q --filter "label=com.docker.compose.project=$project")
}

volume_device() { # the folder a bind-mounted volume points at (nothing for an ordinary volume)
  # Never fails: a volume that cannot be inspected is simply not on the disk.
  local out
  out=$(docker volume inspect -f '{{ index .Options "device" }}' "$1" 2>/dev/null || true)
  [[ "$out" == "<no value>" ]] || printf '%s\n' "$out"
}

copy_verified() { # copy_verified <source mount args> <target mount args> : /from into /to, then compare
  # Every file and folder, with owners, modes and times (cp -a), then the same number of entries
  # and the same total size of regular files on both sides, or it fails and nothing is removed.
  # shellcheck disable=SC2016 # expanded inside the helper container, on purpose
  lab_helper "$@" -- '
    set -e
    find /to -mindepth 1 -delete
    cp -a /from/. /to/
    chown --reference=/from /to
    chmod --reference=/from /to
    a=$(cd /from && find . | wc -l); b=$(cd /to && find . | wc -l)
    s=$(cd /from && find . -type f -printf "%s\n" | awk "{t+=\$1} END {print t+0}")
    d=$(cd /to && find . -type f -printf "%s\n" | awk "{t+=\$1} END {print t+0}")
    [ "$a" = "$b" ] && [ "$s" = "$d" ] || { echo "copy differs: $a/$b entries, $s/$d bytes" >&2; exit 1; }
    echo "$b entries, $((d / 1048576)) MB"'
}

move_to_disk() {
  local dir=${1%/}
  [[ -n "$dir" ]] || fail "give the folder: make labs-storage DIR=/mnt/evo/palisade-labs"
  [[ "$dir" == /* ]] || fail "give the folder as a full path, e.g. /mnt/evo/palisade-labs"
  mkdir -p "$dir" 2>/dev/null || fail "cannot create $dir (is the disk mounted, and writable by $(whoami))?"
  PALISADE_LAB_DATA_DIR=$dir
  lab_storage_ready || fail "$dir is on the same disk as / (or not mounted): the labs' data must go to another disk"
  if [[ -f "$LAB_STORAGE_FILE" ]]; then
    local current
    current=$(sed -n 's/^PALISADE_LAB_DATA_DIR=//p' "$LAB_STORAGE_FILE")
    [[ "$current" == "$dir" ]] || fail "the labs already keep their data in $current: make labs-storage-internal first"
  fi

  local lab
  for lab in "${LABS[@]}"; do lab_stop "$lab"; done

  # The setting is written before anything moves: from here on a lab starts only with its data on
  # the disk, so a move cut short can be run again, and never leaves a lab starting empty.
  printf '# Written by make labs-storage: where the labs keep their data (ADR-0018)\nPALISADE_LAB_DATA_DIR=%s\n' "$dir" >"$LAB_STORAGE_FILE"
  say "The labs now keep their data in $dir (lab/storage.env)."

  local vol key device moved=0
  for lab in "${LABS[@]}"; do
    while read -r vol key; do
      device=$(volume_device "$vol")
      if [[ "$device" == "$dir/$lab/$key" ]]; then
        continue # already there
      fi
      say "  $lab: $key..."
      mkdir -p "$dir/$lab"
      lab_helper -v "$dir/$lab:/lab" -- "mkdir -p '/lab/$key'"
      printf '    copied: '
      copy_verified -v "$vol:/from:ro" -v "$dir/$lab/$key:/to"
      docker volume rm "$vol" >/dev/null
      moved=$((moved + 1))
    done < <(lab_volumes "$lab")
    rm -f "lab/$lab/state/storage.override.yml"
  done
  say ""
  say "$moved volume(s) moved and checked. Start the labs as usual (make wazuh, make greenbone):"
  say "they will refuse to start whenever $dir is not mounted."
  df -h "$dir" | tail -1 | awk '{print "  " $4 " free on the disk"}'
}

move_to_internal() {
  lab_storage_on || { say "The labs already keep their data in Docker's own volumes."; return 0; }
  local dir=$PALISADE_LAB_DATA_DIR
  lab_storage_ready || fail "$dir is not mounted: plug the disk in and run make ssd-mount first"
  local lab
  for lab in "${LABS[@]}"; do lab_stop "$lab"; done

  local key vol project moved=0
  for lab in "${LABS[@]}"; do
    [[ -d "$dir/$lab" ]] || continue
    project=$(lab_project "$lab")
    for key in $(cd "$dir/$lab" && find . -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort); do
      vol="${project}_${key}"
      say "  $lab: $key..."
      docker volume rm "$vol" >/dev/null 2>&1 || true # the bind entry only; the folder is kept
      docker volume create --label "com.docker.compose.project=$project" \
        --label "com.docker.compose.volume=$key" "$vol" >/dev/null
      printf '    copied: '
      copy_verified -v "$dir/$lab/$key:/from:ro" -v "$vol:/to"
      moved=$((moved + 1))
    done
    rm -f "lab/$lab/state/storage.override.yml"
  done
  rm -f "$LAB_STORAGE_FILE"
  say ""
  say "$moved volume(s) moved back into Docker's own volumes and checked; lab/storage.env removed."
  say "The copies on the disk are kept. Once the labs run normally, delete them with:"
  say "  docker run --rm --user 0 -v $dir:/labs --entrypoint sh $LAB_HELPER_IMAGE -c 'rm -rf /labs/wazuh /labs/greenbone'"
}

status() {
  if ! lab_storage_on; then
    say "The labs keep their data in Docker's own volumes (the internal disk)."
    return 0
  fi
  local dir=$PALISADE_LAB_DATA_DIR
  say "The labs keep their data in $dir (lab/storage.env)."
  local fstab
  fstab=$(lab_fstab_target)
  if [[ -n "$fstab" ]] && findmnt -no TARGET "$fstab" >/dev/null 2>&1 && lab_disk_dropped "$fstab"; then
    say "  The disk at $fstab has DROPPED: it is still mounted, but it cannot be read."
    lab_disk_dropped_help "$fstab" 2>&1
    return 1
  fi
  if lab_storage_ready; then
    say "  The disk is mounted at $(lab_storage_mount): $(df -h "$dir" | awk 'NR == 2 {print $4 " free"}')"
    local lab out size
    for lab in "${LABS[@]}"; do
      [[ -d "$dir/$lab" ]] || continue
      # du cannot read every folder a lab's containers create as root, so it may undercount:
      # then it says so rather than print a bare number.
      if out=$(du -sh "$dir/$lab" 2>/dev/null); then size=${out%%$'\t'*}; else size="at least ${out%%$'\t'*}"; fi
      [[ -n "${out%%$'\t'*}" ]] || size="unknown"
      say "  $lab: $size ($(lab_running "$lab" && echo running || echo stopped))"
    done
    usb_mode_line
  else
    say "  The disk is NOT mounted: the labs will not start. Plug it in, then make ssd-mount."
  fi
}

# ---------------------------------------------------------------- the disk: check, eject, mount

disk_mount() { # the mount point to check: the labs' disk, or the one given
  local given=${1:-}
  if [[ -n "$given" ]]; then
    findmnt -no TARGET -T "$given" 2>/dev/null || true
  elif lab_storage_on; then
    lab_storage_mount
  fi
}

USERS_CONTAINERS=()
USERS_VMS=()
USERS_PROCS=()

find_users() { # fills the three lists with what is using mount point $1
  local mount=$1 c line
  USERS_CONTAINERS=()
  USERS_VMS=()
  USERS_PROCS=()
  # Containers: bind mounts from the disk, and volumes whose folder is on it.
  for c in $(docker ps -q 2>/dev/null || true); do
    while IFS='|' read -r type name source; do
      local where=$source
      [[ "$type" == "volume" ]] && where=$(volume_device "$name")
      if [[ -n "$where" && ( "$where" == "$mount" || "$where" == "$mount"/* ) ]]; then
        USERS_CONTAINERS+=("$(docker inspect -f '{{.Name}}' "$c" 2>/dev/null | sed 's#^/##' || echo "$c")")
        break
      fi
    done < <(docker inspect -f '{{range .Mounts}}{{.Type}}|{{.Name}}|{{.Source}}{{"\n"}}{{end}}' "$c" 2>/dev/null || true)
  done
  # VirtualBox machines that are running from it.
  if command -v VBoxManage >/dev/null; then
    while read -r line; do
      local uuid=${line##*\{}
      uuid=${uuid%\}}
      if VBoxManage showvminfo "$uuid" --machinereadable 2>/dev/null | grep -qF "=\"$mount/"; then
        USERS_VMS+=("${line%% \{*}")
      fi
    done < <(VBoxManage list runningvms 2>/dev/null)
  fi
  # Your other programs with a file, folder or working directory on it.
  mapfile -t USERS_PROCS < <(python3 - "$mount" <<'PY'
import os
import sys
mount = sys.argv[1].rstrip("/")
me = os.getpid()
seen = set()
for pid in filter(str.isdigit, os.listdir("/proc")):
    if int(pid) in (me, os.getppid()):
        continue
    paths = []
    try:
        paths.append(os.readlink(f"/proc/{pid}/cwd"))
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                paths.append(os.readlink(f"/proc/{pid}/fd/{fd}"))
            except OSError:
                pass
    except OSError:
        continue  # another user's process: containers are checked separately
    if any(p == mount or p.startswith(mount + "/") for p in paths) and pid not in seen:
        seen.add(pid)
        try:
            name = open(f"/proc/{pid}/comm").read().strip()
        except OSError:
            name = "?"
        print(f"{name} (pid {pid})")
PY
)
}

no_disk_configured() { # no folder given, and the labs use the internal disk: nothing to check
  [[ -z "${1:-}" ]] && ! lab_storage_on || return 1
  say "The labs keep their data on the internal disk (no lab/storage.env), so they do not use an"
  say "external disk. To move them: make labs-storage DIR=/mnt/evo/palisade-labs"
  say "To check a disk anyway: scripts/lab-storage.sh check /mnt/evo"
}

check() { # check [folder] : exit 0 when safe to unplug
  no_disk_configured "${1:-}" && return 0
  local mount
  mount=$(disk_mount "${1:-}")
  if [[ -z "$mount" ]]; then
    say "The disk is not mounted: safe to unplug."
    return 0
  fi
  [[ "$mount" != "/" ]] || fail "that folder is on the internal disk, not a removable one"
  if lab_disk_dropped "$mount"; then
    say "The disk at $mount has DROPPED: it is still mounted, but it cannot be read."
    lab_disk_dropped_help "$mount" 2>&1
    find_users "$mount"
    local x
    for x in ${USERS_CONTAINERS[@]+"${USERS_CONTAINERS[@]}"}; do say "  still using it: container $x"; done
    for x in ${USERS_VMS[@]+"${USERS_VMS[@]}"}; do say "  still using it: VM $x (power it off: VBoxManage controlvm '$x' poweroff)"; done
    return 1
  fi
  find_users "$mount"
  if ((${#USERS_CONTAINERS[@]} + ${#USERS_VMS[@]} + ${#USERS_PROCS[@]} == 0)); then
    say "Nothing is using $mount. Safe to unplug once it is unmounted: make ssd-eject does both."
    return 0
  fi
  say "NOT safe to unplug: $mount is in use by"
  local x
  for x in ${USERS_CONTAINERS[@]+"${USERS_CONTAINERS[@]}"}; do say "  container  $x"; done
  for x in ${USERS_VMS[@]+"${USERS_VMS[@]}"}; do say "  VM         $x (shut it down in VirtualBox)"; done
  for x in ${USERS_PROCS[@]+"${USERS_PROCS[@]}"}; do say "  program    $x"; done
  say "make ssd-eject stops the labs for you; anything else you stop yourself."
  return 1
}

eject() {
  no_disk_configured "${1:-}" && return 0
  local mount
  mount=$(disk_mount "${1:-}")
  [[ -n "$mount" ]] || { say "The disk is not mounted: safe to unplug."; return 0; }
  [[ "$mount" != "/" ]] || fail "that folder is on the internal disk, not a removable one"
  local lab
  if lab_disk_dropped "$mount"; then
    # Nothing can be written to it any more, so stop the labs and drop the dead mount.
    say "The disk at $mount has dropped: stopping the labs and clearing the dead mount."
    for lab in "${LABS[@]}"; do lab_running "$lab" && lab_stop "$lab"; done
    sudo umount -l "$mount" || fail "could not clear the mount at $mount"
    say "Done. Replug the disk, check it (sudo fsck.ext4 -f /dev/<device>, see lsblk -f), then make ssd-mount."
    return 0
  fi
  for lab in "${LABS[@]}"; do
    if lab_running "$lab" && lab_storage_on && [[ "$(lab_storage_mount)" == "$mount" ]]; then
      lab_stop "$lab"
    fi
  done
  check "${1:-}" || fail "stop the items above, then run make ssd-eject again"
  local source disk
  # Lookups that fail leave these empty (and the steps below say so); they never end the script.
  source=$(findmnt -no SOURCE -T "$mount" 2>/dev/null || true)
  disk=$(lsblk -no PKNAME "$source" 2>/dev/null | head -1 || true)
  sync
  say "Unmounting $mount..."
  if [[ -z "$source" ]] || ! udisksctl unmount -b "$source" >/dev/null 2>&1; then
    sudo umount "$mount" || fail "could not unmount $mount: something is still using it (run make ssd-check)"
  fi
  if [[ -n "$disk" ]] && udisksctl power-off -b "/dev/$disk" >/dev/null 2>&1; then
    say "Done: /dev/$disk is unmounted and powered off. Safe to unplug."
  else
    say "Done: $mount is unmounted. Safe to unplug (the drive could not be powered off from here)."
  fi
}

mount_disk() {
  lab_storage_on || fail "the labs keep their data on the internal disk: nothing to mount"
  local target
  target=$(lab_fstab_target)
  # A dropped disk still looks mounted, so this comes before "already mounted".
  if [[ -n "$target" ]] && findmnt -no TARGET "$target" >/dev/null 2>&1 && lab_disk_dropped "$target"; then
    say "The disk at $target has dropped: it is still mounted, but it cannot be read."
    lab_disk_dropped_help "$target" 2>&1
    exit 2
  fi
  if lab_storage_ready; then
    say "Already mounted: $(lab_storage_mount)."
    return 0
  fi
  [[ -n "$target" ]] || fail "no /etc/fstab entry holds $PALISADE_LAB_DATA_DIR: mount the disk by hand"
  say "Mounting $target..."
  mount "$target" 2>/dev/null || sudo mount "$target"
  lab_storage_ready || fail "mounted $target, but $PALISADE_LAB_DATA_DIR is still not there: is it the right disk?"
  say "Mounted. The labs can start again (make wazuh, make greenbone)."
}

# ---------------------------------------------------------------- the USB adapter's mode

lab_usb_device() { # the sysfs folder of the USB device behind the labs' disk (nothing if not USB)
  local source name p
  source=$(findmnt --fstab --evaluate -no SOURCE "$(lab_fstab_target)" 2>/dev/null || true)
  [[ -n "$source" && -b "$source" ]] || return 0
  name=$(lsblk -no PKNAME "$source" 2>/dev/null | head -1 || true)
  [[ -n "$name" ]] || name=$(basename "$source")
  p=$(readlink -f "/sys/block/$name/device" 2>/dev/null || true)
  while [[ -n "$p" && "$p" != "/" ]]; do
    [[ -f "$p/idVendor" ]] && { printf '%s\n' "$p"; return 0; }
    p=$(dirname "$p")
  done
}

usb_driver() { # the driver bound to the USB device's storage interface: uas or usb-storage
  local i
  for i in "$1"/*:*; do
    [[ -L "$i/driver" ]] && { basename "$(readlink -f "$i/driver")"; return 0; }
  done
}

usb_mode_line() { # one status line about the adapter, when the disk is on USB
  local dev driver
  dev=$(lab_usb_device)
  [[ -n "$dev" ]] || return 0
  driver=$(usb_driver "$dev")
  case "$driver" in
    usb-storage) say "  USB adapter $(<"$dev/idVendor"):$(<"$dev/idProduct"): stable mode (usb-storage)" ;;
    uas) say "  USB adapter $(<"$dev/idVendor"):$(<"$dev/idProduct"): fast mode (uas); if the disk drops, see make ssd-stable-mode" ;;
  esac
}

stable_mode() { # switch the adapter from uas to usb-storage, with the disk unmounted
  lab_storage_on || fail "the labs keep their data on the internal disk: no USB disk to set up"
  local target dev driver id
  target=$(lab_fstab_target)
  [[ -n "$target" ]] || fail "no /etc/fstab entry holds $PALISADE_LAB_DATA_DIR"
  # Reconnecting the adapter is an unplug: never while the disk is mounted.
  ! findmnt -no TARGET "$target" >/dev/null 2>&1 || fail "$target is mounted: run make ssd-eject first (this reconnects the adapter)"
  dev=$(lab_usb_device)
  [[ -n "$dev" ]] || fail "could not find the USB adapter behind $target: is the disk plugged in?"
  id="$(<"$dev/idVendor"):$(<"$dev/idProduct")"
  driver=$(usb_driver "$dev")
  if [[ "$driver" == "usb-storage" ]]; then
    say "The adapter $id is already in the stable mode (usb-storage). Nothing to do."
    return 0
  fi
  say "Switching the adapter $id from $driver to the stable mode (usb-storage)..."
  echo "$id:u" | sudo tee /sys/module/usb_storage/parameters/quirks >/dev/null
  echo 0 | sudo tee "$dev/authorized" >/dev/null
  sleep 3
  echo 1 | sudo tee "$dev/authorized" >/dev/null
  sleep 5
  driver=$(usb_driver "$dev")
  [[ "$driver" == "usb-storage" ]] || fail "the adapter is still on ${driver:-no driver}: unplug and replug it, then run this again"
  say "Done: $id is on usb-storage until the next reboot. To keep it after reboots, see"
  say "docs/runbooks/lab-storage.md (Keeping the disk connected). Then: make ssd-mount"
}

case "${1:-status}" in
  use) move_to_disk "${2:-}" ;;
  internal) move_to_internal ;;
  status) status ;;
  check) check "${2:-}" ;;
  eject) eject "${2:-}" ;;
  mount) mount_disk ;;
  stable) stable_mode ;;
  *)
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
