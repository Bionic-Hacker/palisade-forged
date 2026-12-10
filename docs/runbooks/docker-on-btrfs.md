# Runbook: Docker's data on its own btrfs subvolume, without copy-on-write

For a lab machine whose root filesystem is btrfs. Do it once.

**Why.** btrfs copies data on every rewrite, and a database rewrites the same pages constantly. On
the owner's machine, Greenbone's first feed load wrote over 100 GB for a feed of about 20 GB and
took more than seven hours (Chapter 20). Docker's data also sat inside the root subvolume, so every
system snapshot (snapper, on each package upgrade) kept a copy of it, and deleting images freed
nothing. A separate subvolume, with copy-on-write turned off, fixes both.

**The trade-off.** Files without copy-on-write have no btrfs checksums and no btrfs compression, and
system snapshots no longer include Docker's data. Palisade's database is covered by `make backup`;
everything else here is rebuilt or re-downloaded.

**What it costs.** About 30 minutes, then Greenbone's feed reloads (best left overnight). Images are
rebuilt or downloaded again; volumes (Palisade's database, the Wazuh lab) are copied across; Greenbone
is rebuilt from scratch.

Every step ends with a check. If a check fails, stop and use **Going back** at the end.

## 0. Look first (read-only)

```bash
findmnt -no FSTYPE,SOURCE -T /var/lib/docker
sudo btrfs subvolume show /var/lib/docker 2>&1 | head -2
docker info -f 'root={{.DockerRootDir}} driver={{.Driver}} {{.DriverStatus}}'
sudo du -sh /var/lib/docker /var/lib/containerd 2>/dev/null
df -h /
```

- The first line must say `btrfs`. If not, this runbook does not apply.
- If `btrfs subvolume show` describes a subvolume (a `Name:` line) instead of an error, Docker
  already has its own subvolume: check `lsattr -d /var/lib/docker` for a `C`, and stop here if it
  has one.
- If the driver status mentions `io.containerd.snapshotter`, Docker keeps its images under
  `/var/lib/containerd`: do every step marked **containerd** as well.
- Free space must exceed the size of the volumes you keep (about 15 GB here, mostly the Wazuh lab).

## 1. Back up Palisade's database

```bash
make backup
```

*Expected:* `Backup written and verified: backups/palisade-<time>.dump.gpg`. Keep that file until
the end.

## 2. Stop the labs and the stack

```bash
make greenbone-destroy     # type destroy; Greenbone is rebuilt at the end
make wazuh-down            # data kept
docker compose down        # data kept; never add -v
docker ps                  # expect no running containers
```

## 3. Stop Docker

```bash
sudo systemctl stop docker.socket docker.service
sudo systemctl stop containerd     # containerd only
systemctl is-active docker         # expect: inactive
```

Then remove Docker's network bridges. The new Docker creates its networks afresh, with new names
but the same addresses; a bridge left behind by the old one keeps its route, so traffic to the
containers goes to a bridge with nothing on it (found on the owner's machine: the stack ran, but
`localhost:8080` reset every connection).

```bash
for b in $(ip -br link | awk '/^br-/{print $1}'); do sudo ip link delete "$b"; done
ip -br link | grep -c '^br-'       # expect: 0
```

Only Docker names bridges `br-` followed by twelve characters; a virtual-machine bridge such as
`virbr0` is not touched. In fish, wrap the loop in `bash -c '...'`.

## 4. Make the new subvolume

```bash
sudo mv /var/lib/docker /var/lib/docker.old
sudo btrfs subvolume create /var/lib/docker
sudo chattr +C /var/lib/docker
lsattr -d /var/lib/docker          # expect a C among the flags
```

**containerd:** the same four lines with `/var/lib/containerd`.

The move is instant (same filesystem). Files created inside the new subvolume inherit `C`: no
copy-on-write. A subvolume nested in the root subvolume is not part of its snapshots.

## 5. Copy the volumes across

Every volume except Greenbone's (rebuilt in step 7), one at a time, naming any that fail. It runs
in `bash`, because fish does not expand `*` in a folder only root can read:

```bash
sudo bash -c '
  mkdir /var/lib/docker/volumes
  chown --reference=/var/lib/docker.old/volumes /var/lib/docker/volumes
  chmod --reference=/var/lib/docker.old/volumes /var/lib/docker/volumes
  cd /var/lib/docker.old/volumes || exit 1
  for v in * .[!.]*; do
    [ -e "$v" ] || continue
    case "$v" in palisade-greenbone_*) continue ;; esac
    cp -a --reflink=never "$v" /var/lib/docker/volumes/ || echo "FAILED: $v"
  done
  echo copy finished'
sudo bash -c 'ls /var/lib/docker.old/volumes | grep -vc ^palisade-greenbone_; ls /var/lib/docker/volumes | wc -l'
sudo lsattr -d /var/lib/docker/volumes/palisade_db-data-18/_data    # expect a C
```

*Expected:* no `FAILED` line, the two counts equal, and a `C` on the database's folder.

`--reflink=never` makes real copies, so the new files are written without copy-on-write. Images are
not copied: they are rebuilt or downloaded again. Greenbone's volumes are gone already (step 2).

## 6. Start Docker

```bash
sudo systemctl start containerd    # containerd only
sudo systemctl start docker
docker info -f '{{.DockerRootDir}}'          # expect /var/lib/docker
docker volume ls | grep -E 'palisade|wazuh'  # expect your volumes, including palisade_db-data-18
```

## 7. Bring everything back

```bash
make dev                  # rebuilds Palisade's images; sign in as usual
make smoke
make wazuh
make smoke-wazuh
make greenbone-destroy    # type destroy; clears its lab files (its volumes were not copied)
make greenbone            # a new Greenbone, a new certificate
make greenbone-wait       # the first feed load; overnight is fine
```

In Palisade, the Greenbone integration's certificate changed: Certificate > Forget the pin > Read the
server's certificate, pin it if it matches `make greenbone-login`, and update the login with
Replace login. Then `make smoke-greenbone`.

## 8. Remove the old copy (after a day of normal use)

```bash
sudo rm -rf /var/lib/docker.old
sudo rm -rf /var/lib/containerd.old    # containerd only
df -h /
```

If `rm` says `Operation not permitted` on some folders, they are btrfs subvolumes (Docker's btrfs
storage driver made them): list them with `sudo btrfs subvolume list -o /var/lib/docker.old` and
remove each with `sudo btrfs subvolume delete <path>`, then run `rm` again.

If `df` barely moves, system snapshots are holding the space: every snapshot taken before the move,
or while `docker.old` still existed, contains a copy of Docker's old data (on the owner's machine,
48 GB came back only once they were deleted). List them, delete those, then take a fresh snapshot
as your new rollback point; it no longer includes Docker, which now has its own subvolume:

```bash
sudo snapper list                       # note the numbers up to the move, and any taken since
sudo snapper delete <first>-<last>      # for example 223-234; never the one marked as booted (*)
sudo snapper create -d "After Docker moved to its own subvolume"
sudo btrfs subvolume list -d /          # snapshots still being freed; empty when done
df -h /
```

btrfs frees deleted snapshots in the background; give it a few minutes. The trade-off: you can no
longer roll the system back to before those snapshots.

## Going back (any time before step 8)

```bash
sudo systemctl stop docker.socket docker.service
sudo mv /var/lib/docker /var/lib/docker.new && sudo mv /var/lib/docker.old /var/lib/docker
# containerd: the same with /var/lib/containerd, with containerd stopped
sudo systemctl start docker
```

Everything is as it was, except Greenbone, which step 2 removed: `make greenbone` rebuilds it. If
Palisade's database needs it, `make restore FILE=backups/palisade-<time>.dump.gpg`.

## When something goes wrong

| What you see | Meaning | Do |
|---|---|---|
| `findmnt` says something other than `btrfs` | Not a btrfs root | Nothing to do: this runbook does not apply |
| `lsattr` shows no `C` after `chattr +C` | The flag did not take | Stop; go back; report the output |
| `cp` stops with `No space left on device` | Not enough free space for the volumes | Go back; free space; start again from step 3 |
| `docker volume ls` is missing a volume | The copy missed it | Go back; nothing is lost |
| `make dev` cannot reach the database | The volume copy is incomplete | `make restore FILE=...` with the step 1 backup, or go back |
| Containers are healthy but `localhost:8080` resets, and containers cannot resolve names | A bridge left by the old Docker holds the same addresses (`ip -br addr` shows two `br-` with one subnet, one `DOWN`) | Delete the `br-` bridges that `docker network ls` does not list (`ip link delete`) |
| `rm -rf /var/lib/docker.old` frees almost nothing | System snapshots still hold the old data | Step 8: delete the snapshots from before the move, then take a new one |
| `make greenbone` stops with no message after the memory note | `df` as your user cannot enter the new subvolume (its folder is root-only); fixed in `scripts/greenbone.sh` | Pull the latest; the disk check now reads the parent folder |
| `smoke-wazuh` misses rules 100214 and 100215 right after `make wazuh` | The Wazuh agent starts reading the audit file at its end; events written before it was watching are not read | Run `make smoke-wazuh` again once Wazuh is up |
