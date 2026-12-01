# Runbook: upgrading the database to PostgreSQL 18

Palisade moved from PostgreSQL 17 to 18 (ADR-0016). A major version cannot read an older one's data
folder, so your data is moved with a backup and restore. It takes a minute or two on a lab database.

## Before you start

- Pull the change: `git checkout main && git pull`.
- `gpg` is installed (`make backup` already needs it).
- About twice your database's size free on disk. Check it with `docker system df -v | grep db-data`.

If you run `make dev` first, it stops with a message telling you to run `make upgrade-db`. Nothing
is changed when that happens.

## Upgrade

```bash
make upgrade-db
```

Type `upgrade` when asked. *Expected*, in four steps:

1. Palisade stops; PostgreSQL 17 opens your data with no network, and counts every table.
2. `Backup written and verified: backups/palisade-pg17-<time>.dump.gpg`.
3. The stack starts on PostgreSQL 18 and the backup is restored; every tenant's audit chain verifies.
4. `all N tables hold every row they held before`, `Palisade answers through the web proxy`, then
   `Upgrade complete`.

Then sign in and check a few pages as usual. `make smoke` and `make smoke-wazuh` should pass.

## Removing the old volume

The PostgreSQL 17 volume is kept, unchanged, as the way back. When you're satisfied, for example
after a day of normal use, remove it:

```bash
docker volume rm palisade_db-data
```

`make clean` does not remove it, because the compose file no longer names it.

Keep the `palisade-pg17-*.dump.gpg` backup until you remove the volume. It needs the
`PALISADE_BACKUP_PASSPHRASE` in your `.env`.

## If something goes wrong

The upgrade stops at the first problem and says where your data is. It's always in two places: the
backup file and the untouched PostgreSQL 17 volume.

| What you see | Meaning | Do |
|---|---|---|
| `PostgreSQL 17 did not start on palisade_db-data` | The old data could not be opened | `docker logs palisade-pg17-upgrade` while it runs, or ask for help; nothing has changed |
| `the backup did not read back` | The dump or its encryption failed | Nothing has changed; check free disk space and run again |
| `the restore did not complete` | PostgreSQL 18 refused part of the backup and rolled it back | Go back (below), then report it |
| `data is missing after the restore` | A table holds fewer rows than before | Go back (below), then report it |
| `did not become ready through the web proxy` | The data moved, but the stack is not answering | `make logs`; usually `docker compose restart web` fixes it |
| `the PostgreSQL 18 volume already exists` | It finished before, or an earlier attempt stopped part way | Follow the two cases in the message |

## Going back to PostgreSQL 17

```bash
docker compose down
docker volume rm palisade_db-data-18
git checkout 2d08b31   # the last release on PostgreSQL 17
make dev
```

Your PostgreSQL 17 data is exactly as it was before the upgrade. Return to `main` and run
`make upgrade-db` again once the problem is fixed.

## Later: PostgreSQL 19

Once Amazon RDS supports PostgreSQL 19, the move is the same procedure with the version numbers
changed: a new volume, `make upgrade-db`, and the same checks.
