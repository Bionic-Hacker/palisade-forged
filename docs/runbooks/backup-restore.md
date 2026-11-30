# Runbook: backup and restore

The database holds the evidence: every tenant's hash-chained audit log, the approval history, the
users, and the integration registry. Losing it loses the record of who did what. `make backup`
writes an encrypted copy; `make restore` puts one back and proves the audit chains survived.

## What a backup is

- A full PostgreSQL dump (`pg_dump`, custom format) of the application database, taken inside the
  database container while the stack runs. It is consistent: one snapshot, even mid-traffic.
- Streamed straight into `gpg --symmetric` (AES-256 with an integrity check) on the host, so no
  unencrypted copy is ever written to disk.
- Written to `backups/palisade-<UTC time>.dump.gpg`, mode 600, in a folder git ignores. The newest
  14 are kept (`BACKUP_KEEP=30 make backup` keeps more; `BACKUP_DIR=/mnt/usb make backup` writes
  elsewhere).
- Decrypted and read back before the script reports success. A backup that cannot be read is
  deleted, not kept.

Database roles and their passwords are not in the backup: they belong to the database server and
are created by `db/bootstrap-roles.sh` when the stack is first started.

The audit export (`palisade-audit-export`, what Wazuh reads) is not in the backup either: it is a
copy of the audit log, which is. A restore brings back the export's position with the rest of the
database, so records after the backup's point are sent to Wazuh again (ADR-0011); nothing is lost.

## The two secrets a restore needs

| Secret | Where | Without it |
|---|---|---|
| `PALISADE_BACKUP_PASSPHRASE` | `.env`, created by the first `make backup` | No backup can be decrypted. |
| `PALISADE_MFA_ENCRYPTION_KEY` in use when the backup was made | `.env` | MFA secrets and stored integration credentials in the backup cannot be read: everyone must re-enroll MFA and every tool must be reconnected. |

**Copy both into a password manager now, and keep them apart from the backups.** A backup kept
next to its passphrase protects nothing, and one whose passphrase was only on the lost machine
restores nothing.

## Take a backup

```bash
make backup
```

```
Backup written: backups/palisade-20261127T180000Z.dump.gpg (116K, 116 archive entries, verified readable)
```

Then copy the file off the machine (a USB drive, a second computer, cloud storage). It is
encrypted, so it is safe in storage you do not fully trust; the passphrase is what must stay
private.

**On a schedule** (Linux or WSL, daily at 02:15), add with `crontab -e`:

```
15 2 * * * cd /path/to/palisade-forged && ./scripts/backup.sh >> backups/backup.log 2>&1
```

## Restore

A restore **replaces the whole database** with the backup. Anything written after the backup was
taken is gone.

```bash
make restore FILE=backups/palisade-20261127T180000Z.dump.gpg
```

It asks you to type `restore`, then:

1. Decrypts the file. A wrong passphrase, or a file altered by even one byte, stops here with
   nothing changed.
2. Stops the API, the worker and the web proxy, so nothing writes during the restore.
3. In a single transaction, drops the application schema and rebuilds it from the backup. If any
   statement fails, the whole transaction rolls back and the database is exactly as it was.
4. Starts them again, waits until the API is ready, and verifies every tenant's audit
   chain. A chain that does not verify fails the restore: the evidence did not survive intact.

```
Restored. Verifying the audit chains:
lab: intact, 42 records, head 5c1e…
Restore complete: every tenant's audit chain verifies.
```

Then run `make smoke` to confirm the stack works end to end.

### Restoring onto a new machine

1. Clone the repository and copy in the `.env` from your password manager, or run `make env` and
   then put back `PALISADE_BACKUP_PASSPHRASE` and the `PALISADE_MFA_ENCRYPTION_KEY` that was in
   use when the backup was made.
2. `make dev` (creates the database and its roles).
3. `make restore FILE=...`

### Restoring a backup taken before a key rotation

The backup's MFA secrets and credentials are under the key that was current when it was taken.
Put that key in `PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY`, `make dev`, restore, then
`make rotate-keys` to move them under the current key ([key rotation](key-rotation.md)).

### Restoring a backup from an older version

The backup holds its own schema version (`alembic_version`). After the restore, `make migrate`
brings it up to the running code.

## Test the restore

A backup that has never been restored is a hope, not a backup. CI restores one on every change
(the `stack` job: backup, restore, verify the audit chains, then the smoke tests again). Do the same
on your own machine at least monthly, and after any change to the database or these scripts:

```bash
make backup && RESTORE_CONFIRM=yes make restore FILE="$(ls -1 backups/*.dump.gpg | tail -n 1)" && make smoke
```

## Troubleshooting

- **`Could not decrypt`:** the passphrase in `.env` is not the one the backup was made with, or the
  file was changed (copy it again from your off-machine copy).
- **`The restore failed and was rolled back`:** the database is unchanged. The line above it is
  PostgreSQL's reason. A missing role means the stack was not started with `make dev` first.
- **The audit chain does not verify after a restore:** the backup was altered before it was
  encrypted, or the database was changed by hand. Restore an earlier backup and treat it as an
  incident.

## Enterprise path

The same guarantees, managed: RDS automated backups with point-in-time recovery, encrypted with a
KMS key, copied to a second region and to a separate AWS account (so one compromised account
cannot delete both). The restore drill stays: restore to a scratch instance on a schedule, run
`verify-audit` against it, and record the result.
