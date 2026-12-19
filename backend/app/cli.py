"""Operator commands.

    python -m app.cli create-tenant --slug acme --name "Acme Corp"     (schema owner)
    python -m app.cli create-admin --email you@example.com [--name NAME] [--tenant lab]
    python -m app.cli verify-audit
    python -m app.cli refresh-intel [--force]     (CISA KEV, Vulnrichment, FIRST EPSS; ADR-0013)
    python -m app.cli set-scan-login --tenant lab --integration NAME [--clear]
                                  (Greenbone's scan-only login, read from standard input; ADR-0023)

create-admin and verify-audit run as the application database role, so row-level security applies
to them exactly as it does to the API: each binds the tenant it works in. create-tenant is tenant
provisioning, which the app role is not permitted to do (it may only read tenants), so it runs as
the schema owner: `make create-tenant` runs it in the migrate container, the only container that
holds the migrator credential.
"""

from __future__ import annotations

import argparse
import re
import sys
import uuid
from collections.abc import Sequence
from typing import TextIO

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import DbRole, Settings, get_settings
from app.db.session import build_engine, build_session_factory
from app.db.tenancy import bind_tenant
from app.integrations.wazuh import split_login
from app.models.audit import AuditResult
from app.models.integration import Integration
from app.models.tenant import Tenant
from app.models.user import Role, User
from app.security.mfa import MfaService
from app.security.passwords import PasswordHasher, generate_temporary_password
from app.security.secrets import CredentialError, ScanBox, SecretBox
from app.services import audit
from app.services.audit import SYSTEM_CONTEXT, AuditAction, verify_chain
from app.services.intel import IntelService

CLI_ACTOR = "cli"
_email = TypeAdapter(EmailStr)


_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


def create_tenant(db: Session, slug: str, name: str, out: TextIO) -> int:
    if not _SLUG.fullmatch(slug):
        print("error: slug must be 2-63 lowercase letters, digits or hyphens", file=sys.stderr)
        return 2
    name = name.strip()
    if not 1 <= len(name) <= 100:
        print("error: name must be 1-100 characters", file=sys.stderr)
        return 2
    if db.scalar(select(Tenant.id).where(Tenant.slug == slug)) is not None:
        print(f"error: tenant {slug!r} already exists", file=sys.stderr)
        return 1
    tenant = Tenant(id=uuid.uuid4(), slug=slug, name=name, is_platform=False)
    db.add(tenant)
    db.flush()
    # The new tenant's audit chain starts with its own creation.
    audit.record(
        db,
        action=AuditAction.TENANT_CREATED,
        result=AuditResult.SUCCESS,
        actor=CLI_ACTOR,
        ctx=SYSTEM_CONTEXT,
        resource_type="tenant",
        resource_id=str(tenant.id),
        details={"slug": slug, "name": name},
        tenant_id=tenant.id,
    )
    db.commit()
    print(f"Created tenant {slug} ({tenant.id})", file=out)
    return 0


def create_admin(
    db: Session, settings: Settings, email: str, name: str, tenant_slug: str, out: TextIO
) -> int:
    # A deployed environment never prints a password: it would land in a log kept for a year.
    # Storing it in a secrets manager returns with the AWS deploy window (Phase 6).
    if settings.is_deployed:
        print("error: create-admin prints a password; not permitted when deployed", file=sys.stderr)
        return 2
    try:
        normalized = str(_email.validate_python(email)).strip().lower()
    except ValidationError:
        print(f"error: not a valid email address: {email!r}", file=sys.stderr)
        return 2
    tenant = db.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
    if tenant is None or tenant.is_platform:
        print(f"error: no customer tenant with slug {tenant_slug!r}", file=sys.stderr)
        return 2
    taken = db.execute(
        text("SELECT 1 FROM palisade.login_lookup(:email)"), {"email": normalized}
    ).first()
    if taken is not None:
        print(f"error: a user with email {normalized} already exists", file=sys.stderr)
        return 1

    bind_tenant(db, tenant.id)
    # No default credentials: a random one-time password the administrator must replace at first
    # sign-in, followed by mandatory MFA enrollment (every role requires MFA).
    password = generate_temporary_password()
    user = User(
        tenant_id=tenant.id,
        email=normalized,
        display_name=name,
        role=Role.ADMINISTRATOR,
        password_hash=PasswordHasher(settings).hash(password),
        must_change_password=True,
    )
    db.add(user)
    db.flush()
    audit.record(
        db,
        action=AuditAction.USER_CREATED,
        result=AuditResult.SUCCESS,
        actor=CLI_ACTOR,
        ctx=SYSTEM_CONTEXT,
        resource_type="user",
        resource_id=str(user.id),
        details={"email": normalized, "role": Role.ADMINISTRATOR.value, "via": "cli"},
        tenant_id=tenant.id,
    )
    db.commit()
    print(f"Created ADMINISTRATOR {normalized} in tenant {tenant.slug}", file=out)
    print(f"One-time password: {password}", file=out)
    print(
        "It is valid once. At first sign-in you must set a new password and enroll "
        "two-factor authentication.",
        file=out,
    )
    return 0


def verify_audit(db: Session, out: TextIO) -> int:
    """Verify every tenant's chain. Exit 1 if any is broken."""
    broken = 0
    for tenant in db.scalars(select(Tenant).order_by(Tenant.slug)):
        result = verify_chain(db, tenant.id)
        if result.intact:
            print(
                f"{tenant.slug}: intact, {result.records_checked} records, head {result.head_hash}",
                file=out,
            )
        else:
            broken += 1
            print(
                f"{tenant.slug}: AUDIT CHAIN BROKEN at seq={result.first_break_seq}: "
                f"{result.problem} ({result.records_checked} records checked)",
                file=out,
            )
    return 1 if broken else 0


def rotate_keys(db: Session, settings: Settings, out: TextIO, *, check: bool) -> int:
    """Re-encrypt every MFA secret and integration credential under the current key.

    Run after making the old key the previous one (docs/runbooks/key-rotation.md). Safe to run
    again: only what the previous key alone can read is touched. With --check, nothing changes:
    it reports what is still under the previous key and exits 1 if anything is, so the previous
    key is removed only once this exits 0. Exit 2 if any secret cannot be read by either key.
    """
    if settings.mfa_previous_encryption_key is None and not check:
        print("No previous key is configured, so nothing can be under it. Nothing to do.", file=out)
    mfa, box = MfaService(settings), SecretBox(settings)
    remaining, unreadable = 0, 0
    for tenant in db.scalars(select(Tenant).order_by(Tenant.slug)).all():
        bind_tenant(db, tenant.id)
        secrets_moved = credentials_moved = 0
        users = db.scalars(
            select(User).where(
                or_(User.mfa_secret.is_not(None), User.mfa_pending_secret.is_not(None))
            )
        )
        for user in users:
            for field in ("mfa_secret", "mfa_pending_secret"):
                token = getattr(user, field)
                try:
                    if token is None or not mfa.needs_rotation(token):
                        continue
                except RuntimeError:
                    unreadable += 1
                    print(f"{tenant.slug}: UNREADABLE {field} for user {user.id}", file=out)
                    continue
                secrets_moved += 1
                if not check:
                    setattr(user, field, mfa.rotate(token))
        for integration in db.scalars(
            select(Integration).where(Integration.credential_sealed.is_not(None))
        ):
            sealed = integration.credential_sealed
            ids = {"integration_id": integration.id, "tenant_id": integration.tenant_id}
            try:
                if sealed is None or not box.needs_rotation(sealed, **ids):
                    continue
            except CredentialError:
                unreadable += 1
                print(
                    f"{tenant.slug}: UNREADABLE credential for integration {integration.id}",
                    file=out,
                )
                continue
            credentials_moved += 1
            if not check:
                integration.credential_sealed, integration.credential_fingerprint = box.reseal(
                    sealed, **ids
                )
        remaining += secrets_moved + credentials_moved
        verb = "still under the previous key" if check else "re-encrypted under the current key"
        print(
            f"{tenant.slug}: {secrets_moved} MFA secrets and "
            f"{credentials_moved} credentials {verb}",
            file=out,
        )
        if check or not (secrets_moved or credentials_moved):
            db.rollback()
            continue
        audit.record(
            db,
            action=AuditAction.KEYS_ROTATED,
            result=AuditResult.SUCCESS,
            actor=CLI_ACTOR,
            ctx=SYSTEM_CONTEXT,
            resource_type="encryption_key",
            resource_id="mfa_encryption_key",
            # Counts, under key names clear of the redaction patterns (secret, credential...).
            details={
                "mfa_enrollments": secrets_moved,
                "integration_logins": credentials_moved,
                "via": "cli",
            },
            tenant_id=tenant.id,
        )
        db.commit()
    if unreadable:
        print(
            f"{unreadable} secret(s) could not be read by either key: keep the previous key.",
            file=out,
        )
        return 2
    if check:
        if remaining:
            print("Run `make rotate-keys` before removing the previous key.", file=out)
        else:
            print("Nothing is under the previous key: it can be removed.", file=out)
        return 1 if remaining else 0
    return 0


def set_scan_login(
    db: Session,
    settings: Settings,
    tenant_slug: str,
    name: str,
    login: str | None,
    out: TextIO,
) -> int:
    """Store (or with ``login`` None, clear) Greenbone's scan-only login (ADR-0023).

    Sealed under the scan key, which only the worker holds: run it in the worker's container
    (make scan-login). The login arrives on standard input, never as an argument, so it stays out
    of the process list and shell history.
    """
    tenant = db.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
    if tenant is None:
        print(f"There is no tenant {tenant_slug!r}.", file=out)
        return 2
    bind_tenant(db, tenant.id)
    integration = db.scalar(
        select(Integration).where(Integration.name == name, Integration.connector == "openvas")
    )
    if integration is None:
        names = sorted(
            db.scalars(
                select(Integration.name).where(
                    Integration.connector == "openvas", Integration.disconnected_at.is_(None)
                )
            )
        )
        print(f"Tenant {tenant_slug} has no Greenbone integration called {name!r}.", file=out)
        print(
            "Its Greenbone integrations: " + ", ".join(repr(n) for n in names)
            if names
            else "It has none yet: register Greenbone on Integrations first.",
            file=out,
        )
        return 2
    if integration.disconnected_at is not None:
        print(f"{name} is disconnected.", file=out)
        return 2
    if login is None:
        integration.scan_credential_sealed = None
        integration.scan_credential_fingerprint = None
        integration.scan_credential_set_at = None
        fingerprint = None
    else:
        try:
            user, _ = split_login(login)
            box = ScanBox(settings)
        except ValueError:
            print("The login must be username:password.", file=out)
            return 2
        except CredentialError as exc:
            print(str(exc), file=out)
            return 2
        if integration.credential_sealed is not None:
            reading = SecretBox(settings).open(
                integration.credential_sealed,
                integration_id=integration.id,
                tenant_id=integration.tenant_id,
            )
            if split_login(reading)[0] == user:
                print(
                    "That is the reading (Observer) account: the scan login must be the "
                    "separate scan-only account (make greenbone creates palisade-scanner).",
                    file=out,
                )
                return 2
        integration.scan_credential_sealed = box.seal(
            login, integration_id=integration.id, tenant_id=integration.tenant_id
        )
        fingerprint = box.fingerprint(login)
        integration.scan_credential_fingerprint = fingerprint
        integration.scan_credential_set_at = utcnow()
    audit.record(
        db,
        action=AuditAction.SCAN_LOGIN_SET,
        result=AuditResult.SUCCESS,
        actor=CLI_ACTOR,
        ctx=SYSTEM_CONTEXT,
        resource_type="integration",
        resource_id=str(integration.id),
        details={"name": integration.name, "cleared": login is None, "fingerprint": fingerprint},
    )
    db.commit()
    print(
        f"Scan login for {name} " + ("cleared." if login is None else f"set ({fingerprint})."),
        file=out,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    tenant = commands.add_parser(
        "create-tenant", help="provision a tenant (runs as the schema owner)"
    )
    tenant.add_argument("--slug", required=True)
    tenant.add_argument("--name", required=True)
    admin = commands.add_parser(
        "create-admin", help="create an ADMINISTRATOR with a one-time password"
    )
    admin.add_argument("--email", required=True)
    admin.add_argument("--name", default="Administrator")
    admin.add_argument("--tenant", default="lab", help="tenant slug (default: lab)")
    commands.add_parser("verify-audit", help="verify every tenant's audit hash chain")
    rotate = commands.add_parser(
        "rotate-keys",
        help="re-encrypt MFA secrets and integration credentials under the current key",
    )
    rotate.add_argument(
        "--check", action="store_true", help="report what is still under the previous key"
    )
    intel = commands.add_parser(
        "refresh-intel",
        help="read CISA KEV, CISA Vulnrichment and FIRST EPSS now, then every deadline",
    )
    intel.add_argument("--force", action="store_true", help="read every feed even if it is not due")
    scan = commands.add_parser(
        "set-scan-login",
        help="store Greenbone's scan-only login (username:password on standard input)",
    )
    scan.add_argument("--tenant", default="lab", help="tenant slug (default: lab)")
    scan.add_argument("--integration", required=True, help="the Greenbone integration's name")
    scan.add_argument("--clear", action="store_true", help="remove the scan login")
    return parser


def refresh_intel(settings: Settings, out: TextIO, *, force: bool) -> int:
    """Run one intelligence refresh (ADR-0013) and say what happened."""
    engine = build_engine(settings, DbRole.APP)
    try:
        service = IntelService(build_session_factory(engine), settings)
        run = service.refresh(force=force)
    finally:
        engine.dispose()
    print(run.summary(), file=out)
    return 1 if run.failed else 0


def main(
    argv: Sequence[str] | None = None,
    settings: Settings | None = None,
    out: TextIO = sys.stdout,
    stdin: TextIO = sys.stdin,
) -> int:
    args = build_parser().parse_args(argv)
    settings = settings or get_settings()
    if args.command == "refresh-intel":
        return refresh_intel(settings, out, force=args.force)
    role = DbRole.MIGRATOR if args.command == "create-tenant" else DbRole.APP
    engine = build_engine(settings, role)
    try:
        with build_session_factory(engine)() as db:
            if args.command == "create-tenant":
                return create_tenant(db, args.slug, args.name, out)
            if args.command == "create-admin":
                return create_admin(db, settings, args.email, args.name, args.tenant, out)
            if args.command == "rotate-keys":
                return rotate_keys(db, settings, out, check=args.check)
            if args.command == "set-scan-login":
                login = None if args.clear else stdin.readline().strip()
                return set_scan_login(db, settings, args.tenant, args.integration, login, out)
            return verify_audit(db, out)
    finally:
        engine.dispose()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
