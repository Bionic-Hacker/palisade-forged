# Runbook: rotating the encryption key

`PALISADE_MFA_ENCRYPTION_KEY` encrypts every MFA secret, and every stored integration credential
is sealed under a key derived from it. Rotate it on a schedule (yearly is a sensible default),
when someone who could read it leaves, or at once if it may have leaked.

Rotation needs no downtime and signs nobody out. For a while two keys are configured: the new
one encrypts, and the old one is still accepted for reading. `rotate-keys` then re-encrypts
everything under the new key, and only after a check confirms nothing is left does the old one go.

## Steps

1. **Back up first.** `make backup` (see [backup and restore](backup-restore.md)). Keep the backup
   with the *old* key: it can only be read with it.
2. **Make a new key.** `make new-key` prints one.
3. **Swap the keys in `.env`.** Move the current value to the previous slot and put the new key in
   the current slot:

   ```
   PALISADE_MFA_ENCRYPTION_KEY=<the new key>
   PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY=<the old key>
   ```

4. **Restart with both keys.** `make dev`. Everyone stays signed in; secrets under the old key are
   still read, and anything new is written under the new key.
5. **Re-encrypt.** `make rotate-keys`. It prints, per tenant, how many MFA secrets and credentials
   it moved, and writes a `security.keys_rotated` record to each affected tenant's audit log.
   It is safe to run again: only what the old key alone can read is touched.
6. **Confirm.** `make rotate-keys CHECK=1` must end with
   `Nothing is under the previous key: it can be removed.` and exit 0.
7. **Remove the old key.** Delete the `PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY` line (or leave it
   empty) and `make dev` again.
8. **Verify.** Sign in with MFA, open Integrations and run a health check, and `make verify-audit`.

## If something goes wrong

- **`rotate-keys` exits 2 and lists UNREADABLE secrets.** Neither configured key can read them, so
  the old key in step 3 is not the key they were written with. Change nothing else, put the right
  old key back in the previous slot, and run it again. Never remove the previous key while
  anything is unreadable: those secrets would be lost.
- **You removed the old key too early.** Put it back as the previous key and resume at step 4.
- **Credential fingerprints changed.** Expected: fingerprints are keyed, so they change with the key.

## At enterprise scale

The same seam (`SecretBox` and `MfaService`) moves to a cloud KMS or HashiCorp Vault: the key
never leaves the KMS, rotation becomes a KMS key version, and `rotate-keys` re-wraps data keys
instead of re-encrypting under a key held in the environment.
