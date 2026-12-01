# ADR-0016: PostgreSQL 18, and a tested path between major versions

- Status: Accepted
- Date: 2026-12-01
- Between Phase 2 and Phase 3

## Context
Palisade ran on PostgreSQL 17. Dependabot proposed jumping to 19 (#24) by changing the image tag.
Merging that would have stopped the database from starting on the owner's machine, for two
reasons:

1. A major version cannot open an older one's data folder. Moving between majors takes a dump and
   restore, `pg_upgrade`, or logical replication.
2. From PostgreSQL 18, the official Docker image keeps its data in a version-named folder
   (`PGDATA=/var/lib/postgresql/18/docker`) and declares its volume at `/var/lib/postgresql`, not
   `/var/lib/postgresql/data`. Our compose file mounted the old path.

The cloud deployment will run on Amazon RDS. RDS has supported PostgreSQL 18 since November 2025,
starting with 18.1. PostgreSQL 19 was released on 2026-11-19, and at the time of this decision RDS
offered it only in its preview environment, which deletes instances after 60 days.

## Decision: PostgreSQL 18
The owner chose 18: a year of point releases, supported on RDS, so the lab runs the same major
version the cloud deployment will. 19 is taken once RDS supports it, through the same tooling.

## Decision: a new volume per major version, and the old one is kept
The compose file mounts `db-data-18` at `/var/lib/postgresql`. The PostgreSQL 17 volume
(`palisade_db-data`) is never deleted or changed by the upgrade: it is the way back until the owner
removes it.

## Decision: dump and restore, through the backup Palisade already trusts
`make upgrade-db`:

1. Stops the stack and opens the old volume with PostgreSQL 17 in a throwaway container with no
   network and the same hardening as the compose service. Counts the rows in every table.
2. Writes an encrypted backup with PostgreSQL 17's own `pg_dump`, exactly as `make backup` does, and
   proves it decrypts and lists before going on.
3. Starts the stack on PostgreSQL 18 with the new volume (the role bootstrap runs as on any first
   start) and restores with `make restore`: one transaction, then every tenant's audit hash chain
   is verified.
4. Applies any migrations the backup predates, then requires every table to hold at least the rows
   it held before (the worker may add rows once it is running again).

Any failure stops the upgrade and says where the data is: the backup file and the untouched old
volume. A second run refuses rather than overwriting.

`pg_upgrade --link` would be faster, but needs both versions' binaries in one container and
rewrites the old data folder in place, which gives up the way back. A dump and restore of a lab
database takes seconds, reuses the restore path CI already drills, and ends with the audit chain
check.

## Decision: starting the stack refuses an empty database while the data is on 17
`make dev` runs `scripts/db-guard.sh` first. If the PostgreSQL 17 volume exists and the 18 volume
does not, it stops and says to run `make upgrade-db`. Without it, the first `make dev` after the
upgrade lands would open an empty database and Palisade would look wiped.

## Decision: CI proves the owner's path, permanently
A CI job checks out the last PostgreSQL 17 release (fixed at Phase 2, Slice 8), starts it and runs
the smoke tests to create real data, then switches to the new code and checks that `make dev`
refuses, runs `make upgrade-db`, and repeats the smoke, hardening and audit-chain checks on 18. It
also checks the old volume survives and that a second upgrade refuses. Because the starting point
is fixed, the job keeps proving the path for an owner who has not upgraded, across later
migrations.

The test database (CI's service container and `scripts/with-test-db.sh`) moves to 18 in the same
change, so tests run on the version that ships.

## Consequences
- The owner runs `make upgrade-db` once, after pulling this change.
- `make clean` (`docker compose down -v`) removes only volumes the compose file still names, so the
  old volume survives it; the runbook says how to remove it.
- Moving to 19 later is the same procedure with the version numbers changed.
