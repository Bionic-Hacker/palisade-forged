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
make labs-storage-status   # on USB, its last line names the adapter's mode
make ssd-mount             # mounts it at its usual place (from /etc/fstab)
make wazuh                 # start only the labs you need
make greenbone
```

If the status says the adapter is in its fast mode (`uas`) and the disk has dropped before, run
`make ssd-stable-mode` before `make ssd-mount` (see *Keeping the disk connected*).

## If the disk drops

A USB disk that disconnects while mounted (a loose cable, the laptop sleeping, an adapter that
hangs) stays in the mount table, and every read fails. Signs: `Input/output error` in a lab's
logs, a lab that will not start, VirtualBox saying a VM on the disk is not registered, or
`findmnt -no OPTIONS /mnt/evo` showing `shutdown`. `make labs-storage-status`, `make ssd-check`,
`make ssd-mount` and the labs themselves all say `has dropped` and print these steps.

The files are almost always intact; the connection is what is dead. In order, and start nothing
until the last step:

```bash
VBoxManage controlvm Testing poweroff   # any VM running from the disk: it cannot shut down cleanly
make ssd-eject                          # stops the labs and clears the dead mount
# unplug the disk, wait 5 seconds, plug it back in
lsblk -f | grep -i evo                  # its device: sdb1, sdc1, ... (it changes)
sudo fsck.ext4 -f /dev/sdb1             # on its own line; answer y to each fix
make ssd-mount
VBoxManage list vms                     # a VM on the disk should be back
```

*Expected from fsck:* `recovering journal`, `Clearing orphaned inode`, `Free blocks count wrong` or
`extent tree could be shorter` are normal after a drop. Many errors in Pass 2 or 3 are not: stop,
and copy what matters off the disk before starting anything.

If a VM on the disk is still missing: `VBoxManage registervm /mnt/evo/<path>/Testing.vbox`.

## Keeping the disk connected

On the owner's laptop the SSD (a Samsung 870 EVO in a JMicron `152d:0583` USB adapter) dropped
three times in one week, for three reasons. Each has its own fix, and all three are needed.

| Cause | Fix | Lasts |
|---|---|---|
| The laptop sleeps when idle; sleep cuts USB power | KDE *System Settings > Power Management > On AC Power > When inactive: Do nothing* (the screen may still turn off) | Permanent |
| USB power saving (autosuspend, often turned on by TLP) | The udev rule and TLP setting below | Permanent |
| The adapter's fast mode (UAS) hangs, and the kernel resets it | `make ssd-stable-mode`, with the disk unmounted | Until reboot; see below for permanent |

Keep the adapter awake (replace the ID with yours: `lsusb`):

```bash
echo 'ACTION=="add", SUBSYSTEM=="usb", ATTR{idVendor}=="152d", ATTR{idProduct}=="0583", TEST=="power/control", ATTR{power/control}="on"' | sudo tee /etc/udev/rules.d/50-evo-ssd-awake.rules
echo 'USB_DENYLIST="152d:0583"' | sudo tee /etc/tlp.d/50-evo-ssd.conf
sudo udevadm control --reload && sudo tlp start
```

`make ssd-stable-mode` finds the adapter behind the labs' disk itself, does nothing if it is
already stable, and refuses while the disk is mounted: it reconnects the adapter, which is an
unplug. Unmount with `sudo umount /mnt/evo` first, not `make ssd-eject`: eject also powers the
drive off, and a powered-off adapter cannot be found (after an eject, replug it first). Never reconnect it by hand while the disk is mounted; that drops it like a pulled cable.
To keep the stable mode after a reboot, set it where the boot image reads it:

```bash
echo 'options usb-storage quirks=152d:0583:u' | sudo tee /etc/modprobe.d/evo-ssd-no-uas.conf
command -v dracut-rebuild dracut mkinitcpio booster   # which one this machine has
sudo dracut-rebuild    # or: sudo dracut --regenerate-all --force / sudo mkinitcpio -P
```

The stable mode is a little slower, which the labs do not notice. If the disk still drops in it,
plug it straight into the laptop rather than through a hub or dock, or try another port.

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
| `Recreate (data will be lost)?` when starting a lab | The checkout is a branch without lab storage | Answer **N**; `git switch main`, then start it again |
| `... has dropped` | The disk disconnected while mounted | *If the disk drops*, above |
| `make ssd-stable-mode`: `... is mounted` | It reconnects the adapter, so it needs the disk unmounted | `make ssd-eject` first |
| `make ssd-stable-mode`: `could not find the USB adapter` | The disk is unplugged, or not on USB | Plug it in; check `lsblk -f` |
| The status shows `at least` before a size | Some folders the labs' containers made are readable only by root | Nothing: the size is a minimum |
