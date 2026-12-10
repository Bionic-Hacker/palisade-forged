# Runbook: the labs' data on another disk (an external SSD)

The labs (Wazuh, Greenbone, and later ones) can keep their data on another disk, such as a USB SSD
(ADR-0018). Palisade Forged itself, Docker and the images stay on the internal disk, so Palisade
runs with the SSD unplugged; only the labs refuse to start without it.

**Before you start:** the disk is formatted for Linux (ext4) and mounts at the same place on every
boot through `/etc/fstab` (with `nofail`, so the machine still boots without it). On the owner's
machine: a Samsung 870 EVO at `/mnt/evo`.

## Move the labs' data to the SSD (once)

```bash
make labs-storage DIR=/mnt/evo/palisade-labs
make labs-storage-status
```

It stops the labs, copies each volume to `/mnt/evo/palisade-labs/<lab>/<volume>` with owners, modes
and times, compares the number of entries and the total size on both sides, and only then removes
the old volume. It writes `lab/storage.env` first, so if it is cut short you can simply run it
again. Then start the labs as usual:

```bash
make wazuh
make greenbone
make smoke-wazuh
make smoke-greenbone
```

*Expected:* everything passes as before, and `df -h /` shows the space back on the internal disk.

## Before you unplug the SSD

```bash
make ssd-check     # what is using it, and whether it is safe to unplug
make ssd-eject     # stops the labs using it, unmounts it and powers it off
```

`make ssd-eject` stops only the labs. A VirtualBox machine running from the SSD, or any other program
with files open on it, is named for you to close yourself, and the eject waits until it is gone.
*Expected:* `Done: ... Safe to unplug.`

While it is unplugged, Palisade Forged runs normally. `make wazuh` and `make greenbone` refuse with
a message naming the disk; Palisade shows their integrations as down until they are back.

## After plugging it back in

```bash
make ssd-mount     # mounts it at its usual place (from /etc/fstab)
make wazuh
make greenbone
```

## Move the data back to the internal disk

```bash
make labs-storage-internal
```

The same copy and comparison, the other way. The copies on the SSD are kept until you delete them
(the command prints how). Check `df -h /` first: Greenbone alone needs about 55 GB.

## When something goes wrong

| What you see | Meaning | Do |
|---|---|---|
| `... that disk is not mounted` when starting a lab | The SSD is unplugged, or not mounted | Plug it in; `make ssd-mount` |
| `... is on the same disk as /` | The folder given is on the internal disk | Give a folder on the SSD, e.g. `/mnt/evo/palisade-labs` |
| `copy differs: ...` | A copy did not match its source | Nothing was removed: check free space on the SSD (`df -h /mnt/evo`), then run the same command again |
| `NOT safe to unplug ... container` | A lab is still running from the SSD | `make ssd-eject` stops it for you |
| `NOT safe to unplug ... VM` or `program` | Something else has files open on the SSD | Close it, then `make ssd-eject` again |
| `could not unmount` | Something still uses the disk | `make ssd-check` names it |
| A lab says its volume "exists but doesn't match" | A Docker volume from before the move is still there | `make labs-storage DIR=...` again; it finishes the move |
