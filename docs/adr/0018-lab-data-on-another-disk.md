# ADR-0018: The labs' data on another disk; Palisade Forged's stays on the internal one

- Status: Accepted
- Date: 2026-12-10
- Slice: operations, before Phase 3 Slice 2

## Context
The labs beside Palisade Forged are heavy. Measured on the owner's laptop (238 GB internal disk):
Greenbone about 55 GB (a 28.5 GB database, 12 GB of CVE data and 13 GB of images), Wazuh about
21 GB, against 0.14 GB for Palisade Forged's own database. The later phases will add more: logs
and metrics (Phase 4), possibly models (Phase 5), and scanner images (Phase 6). Until production
moves to AWS (Phase 7), all of it runs on that laptop, and the disk filled once already
(Chapter 20). The owner has a 1 TB SSD on USB, and needs to unplug it to travel with the laptop.

## Decision
**Each lab may keep its data in folders on another disk; Palisade Forged's own data never moves.**

- One setting, `PALISADE_LAB_DATA_DIR` (in `lab/storage.env`, written by `make labs-storage`). When
  it is set, each lab's data volumes become bind mounts of `<dir>/<lab>/<volume>`. The list comes from the
  lab's own compose files, so a future lab takes part by being started the same way. Socket
  volumes stay with Docker (runtime only), and external volumes are never moved: the Wazuh lab
  mounts Palisade Forged's audit export, which is Palisade's data.
- **A lab never starts without its disk.** If the folder is not on a mounted disk other than the
  one holding `/`, starting a lab is refused. Without this, Docker would create empty folders on
  the internal disk and a lab would start from nothing and fill it. Stopping, status and cleanup
  still work with the disk unplugged.
- Docker itself, every image, and Palisade Forged (application, worker, database, audit export)
  stay on the internal disk, so Palisade runs with the SSD unplugged; only the labs refuse.
- Moving is a command, not a manual step: `make labs-storage DIR=...` stops the labs, copies each
  volume with owners, modes and times, compares entries and sizes, and only then removes the old
  volume. `make labs-storage-internal` moves it back the same way. The setting is written before
  anything moves, so a move cut short can be run again and never leaves a lab starting empty.
- `make ssd-check` reports everything using the disk: lab containers, running VirtualBox
  machines, and the owner's own programs. `make ssd-eject` stops the labs that use it, then
  unmounts and powers it off. Anything else it names, and leaves to the owner.

## Alternatives considered
- **All of Docker on the SSD.** Every kind of growth lands there with no code change, but Palisade
  Forged could not run at all with the SSD unplugged, and its database would sit on a USB link.
  Rejected once the owner needed to travel with the laptop.
- **Only Greenbone.** It solves today's largest item, not the next phases'.
- **Images on the SSD too** (Docker's data root). Not possible per lab; images stay internal and
  are the growth this decision does not cover. Each new lab's ADR now states its measured disk and
  memory needs, and its start checks for them, as Greenbone's does.

## Consequences
- The internal disk keeps the images (about 21 GB today) and Palisade Forged; the labs' data, the
  part that grows with use, goes to the SSD.
- Unplugging the SSD while a lab runs can damage that lab's data. That data can be rebuilt, and
  `make ssd-eject` is the safe way out. Phase 3 Slice 2 runs Greenbone in scheduled cycles, so it is
  stopped most of the time anyway.
- With the disk plugged in, everything works as before. Without the setting, nothing changes at
  all: CI and machines that do not opt in run the labs exactly as they did.
