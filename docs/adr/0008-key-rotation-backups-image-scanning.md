# ADR-0008: Key rotation, encrypted backups, and image scanning

- **Status:** Accepted
- **Date:** 2026-11-27
- **Phase:** 2, Slice 1

## Context
The Phase 1 exit review listed three gaps that stand between the lab and a deployment anyone
should trust with real data:

1. The MFA encryption key could not be rotated. The integration-credential key is derived from
   it, so changing it would have locked out every MFA secret and stored credential at once.
2. There was no backup and restore. The database holds the audit chain and approval history.
3. Images were pinned by digest, but nothing reported vulnerabilities inside them, and there was
   no SBOM.

Phase 2 connects real tools (Wazuh, then OpenVAS), whose credentials will be sealed under that
key. These come first.

## Decision: key rotation
- **Two keys during a rotation.** `PALISADE_MFA_PREVIOUS_ENCRYPTION_KEY` is accepted for reading;
  `PALISADE_MFA_ENCRYPTION_KEY` is the only key that encrypts. MFA secrets use `MultiFernet`.
  Integration credentials derive both an encryption key and a binding key from each master key,
  and a sealed credential is tried under the current then the previous one.
- **`rotate-keys` re-encrypts everything under the current key,** tenant by tenant inside that
  tenant's row-level-security scope, and audits a `security.keys_rotated` record per tenant
  (counts only). It is idempotent. `--check` reports without changing anything, and exits
  non-zero while anything still needs the previous key, so "it is safe to remove the old key" is
  something a command proves, not something an operator remembers.
- **Fail safe on unreadable data.** If any secret is readable under neither key, nothing is
  changed and the command exits 2 telling the operator to keep the previous key.
- **Settings refuse a previous key without a current one, or equal to it.**

## Decision: backups
- **Encrypted before it touches disk.** `pg_dump` inside the database container streams into
  `gpg --symmetric` (AES-256, integrity-protected) on the host. The passphrase lives in `.env`,
  is generated on first use, and reaches gpg through a file descriptor (never argv, where `ps`
  would show it). gpg runs with a throwaway home directory and no passphrase cache.
- **Verified when taken.** Each backup is decrypted in full (gpg checks integrity only at the end)
  and its table of contents listed; a backup without the audit log's data is deleted, not kept.
- **Restore is all or nothing.** One transaction drops the application schema and rebuilds it, so
  tables a later migration added cannot linger, and any failure leaves the database untouched.
- **A restore is only successful if the evidence verifies.** After the API is back,
  `verify-audit` must pass for every tenant.
- **Tested on every change.** CI's stack job backs up, restores, verifies, and runs the smoke tests
  again.

## Decision: image scanning and SBOM
- **Trivy scans every image Compose runs** (the API and web images as built, and the pinned
  PostgreSQL image) on every change. Fixable HIGH and CRITICAL findings fail CI. Findings with no
  fix yet are not blocking: nothing can be done about them but watch, and Dependabot already
  proposes base image updates.
- **Accepted findings are explicit.** `.trivyignore` lists each accepted CVE with who accepted it,
  why, and a review date. It starts empty.
- **A CycloneDX SBOM per image** is kept as a CI artifact for 90 days.
- **Pins are checked for staleness.** Digest pins stop same-tag security rebuilds from arriving,
  and Dependabot proposes new versions, not new digests. `make image-freshness` (also run in CI,
  warning only) reports every pinned image whose tag has moved on.
- **What the first scan found, and the fixes.** Moving to current digests was not enough:
  - *web:* the stable nginx image pins nginx 1.30.6, with four critical fixes not yet in
    nginx.org's stable packages. The base is now `nginx-unprivileged:mainline-alpine` (nginx
    recommends mainline; same layout, user and configuration), plus `apk upgrade`.
  - *db:* the local server is now a small image (`db/server.Dockerfile`): `apk upgrade`, and
    gosu, whose bundled Go runtime lagged Go's security releases by a year, is deleted and replaced
    by a two-line script over Alpine's `su-exec` (same command line, so the official entrypoint is
    unchanged). Overwriting it in place was not enough: the scanner still saw the Go binary in
    the lower layer until the deletion was recorded.
- **Trivy is installed from its release, checked against a pinned SHA-256,** not through a
  third-party GitHub Action: a hash-pinned binary cannot change underneath the pipeline, and
  security-tool actions are a known supply-chain target.

## Security impact
- Key compromise or staff departure now has a remedy that needs no downtime and signs nobody out.
- Ransomware, disk loss, or a bad migration no longer destroys the audit evidence, provided the
  backups and their passphrase are kept off the machine (the runbook says so prominently).
- Backups are confidential and tamper-evident at rest; a tampered backup is refused.
- Known vulnerabilities in shipped images block a merge instead of reaching a deployment.
- New risk: the backup passphrase is a second secret to protect. It sits in `.env` beside the
  others, and is useless without the backup files, which are kept separately.

## Alternatives considered
- **A KMS or Vault now.** The right enterprise answer, and `SecretBox` keeps its interface so it
  can slot in, but it needs a cloud account or another service the $0 lab does not have yet.
- **Re-encrypt in a migration.** Migrations run as the schema owner, which must never hold
  application secrets; and a rotation is an operation, not a schema change.
- **`age` or OpenSSL for backup encryption.** `age` is not installed by default; `openssl enc`
  has no integrity check and weak passphrase handling. gpg is everywhere and authenticates.
- **`pg_restore --clean`.** It drops only objects in the backup, so tables added after the backup
  survive a restore, and it fails outright on dependencies a newer schema added.
- **Grype, or the Trivy GitHub Action.** Grype is equally good; Trivy also writes the SBOM in one
  tool. The Action adds a third-party dependency with access to the job for no benefit.

## Consequences
- Rotating the JWT key was already possible; both keys now follow the same two-slot pattern.
- Backups are manual or cron-scheduled on the host; RDS automated backups with point-in-time
  recovery replace them in AWS (Phase 5).
- Images are scanned but not yet signed: cosign signing and verification come with the AWS
  deployment, where there is a registry to sign into.
- A newly published CVE in a base image can turn CI red with no code change. That is the point:
  the fix is a digest bump, or a dated entry in `.trivyignore`.
