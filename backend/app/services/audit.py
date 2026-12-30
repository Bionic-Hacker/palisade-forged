"""Writing and verifying the tamper-evident audit log (ADR-0005, spec §29).

Each record's hash covers its own canonical content plus the previous record's hash:

    record_hash = SHA-256(prev_hash || "\\n" || canonical_json(record))

Changing, deleting or reordering any past record breaks every later link, and `verify_chain`
reports the first break. Each tenant has its own chain (ADR-0003). Writes take a transaction-scoped
advisory lock per tenant, so two concurrent requests can never both extend a tenant's chain from
the same previous record (which would fork it), while different tenants never wait on each other.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.logging import redact
from app.db.tenancy import bound_tenant, tenant_scope
from app.models.audit import AuditLog, AuditResult
from app.models.tenant import PLATFORM_TENANT_ID
from app.models.user import User

GENESIS_HASH = "0" * 64
# Seed for the per-tenant advisory lock key (hashtextextended of the tenant id with this seed).
_AUDIT_LOCK_SEED = 0x5A115AD3
_MAX_DETAIL_STRING = 256


class AuditAction(StrEnum):
    LOGIN = "auth.login"
    LOGIN_MFA = "auth.login_mfa"
    LOGOUT = "auth.logout"
    ACCOUNT_LOCKED = "auth.account_locked"
    TOKEN_REFRESH = "auth.token_refresh"  # noqa: S105 - action name, not a secret  # nosec B105
    REFRESH_TOKEN_REUSE = "auth.refresh_token_reuse"  # noqa: S105 - action name, not a secret  # nosec B105
    MFA_ENROLLED = "auth.mfa_enrolled"
    PASSWORD_CHANGED = "auth.password_changed"  # noqa: S105 - action name, not a secret  # nosec B105
    USER_CREATED = "user.created"
    USER_UPDATED = "user.updated"
    USER_MFA_RESET = "user.mfa_reset"
    USER_PASSWORD_RESET = "user.password_reset"  # noqa: S105 - action name, not a secret  # nosec B105
    USER_DELETED = "user.deleted"
    AUDIT_VERIFIED = "audit.verified"
    ACCESS_DENIED = "authz.denied"
    TENANT_CREATED = "tenancy.tenant_created"
    RATE_LIMITED = "security.rate_limited"
    APPROVAL_REQUESTED = "approval.requested"
    APPROVAL_APPROVED = "approval.approved"
    APPROVAL_REJECTED = "approval.rejected"
    APPROVAL_CANCELLED = "approval.cancelled"
    APPROVAL_EXPIRED = "approval.expired"
    APPROVAL_FAILED = "approval.failed"
    INTEGRATION_CREATED = "integration.created"
    INTEGRATION_UPDATED = "integration.updated"
    INTEGRATION_CREDENTIAL_SET = "integration.credential_set"  # nosec B105
    INTEGRATION_HEALTH_CHECKED = "integration.health_checked"
    INTEGRATION_PROBE_BLOCKED = "integration.probe_blocked"
    INTEGRATION_PAUSED = "integration.paused"
    INTEGRATION_RESUMED = "integration.resumed"
    INTEGRATION_DISCONNECTED = "integration.disconnected"
    INTEGRATION_TLS_PINNED = "integration.tls_pinned"
    INTEGRATION_TLS_UNPINNED = "integration.tls_unpinned"
    INTEGRATION_SYNCED = "integration.synced"
    KEYS_ROTATED = "security.keys_rotated"
    ASSET_EXPOSURE_SET = "asset.exposure_set"
    RISK_EXCEPTION_GRANTED = "risk_exception.granted"
    RISK_EXCEPTION_REVOKED = "risk_exception.revoked"
    REPORT_EXPORTED = "report.exported"
    FINDING_EVALUATED = "finding.evaluated"  # FedRAMP's LEV, IRV and PAIN (ADR-0022)
    FEDRAMP_SETTINGS_CHANGED = "fedramp.settings_changed"
    # Scans under approval (ADR-0023)
    SCAN_SCOPE_ACTIVATED = "scan.scope_activated"
    SCAN_SCOPE_RETIRED = "scan.scope_retired"
    SCAN_REQUESTED = "scan.requested"
    SCAN_CANCELLED = "scan.cancelled"
    SCAN_STARTED = "scan.started"
    SCAN_FINISHED = "scan.finished"
    SCAN_STOPPED = "scan.stopped"
    SCAN_FAILED = "scan.failed"
    SCAN_LOGIN_SET = "integration.scan_login_set"  # nosec B105


@dataclass(frozen=True)
class RequestContext:
    source_ip: str | None = None
    user_agent: str | None = None
    correlation_id: str | None = None
    # Not part of the audit record itself; carried to the security event it may produce.
    method: str | None = None
    endpoint: str | None = None  # route template, e.g. "/api/v1/auth/login"


SYSTEM_CONTEXT = RequestContext()


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def _clean_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Redact sensitive keys and bound string sizes: audit details are evidence, not a dump."""
    cleaned = redact(details or {})

    def bound(value: Any) -> Any:
        if isinstance(value, str):
            return value[:_MAX_DETAIL_STRING]
        if isinstance(value, dict):
            return {str(k): bound(v) for k, v in value.items()}
        if isinstance(value, list):
            return [bound(v) for v in value]
        if value is None or isinstance(value, bool | int):
            return value
        return str(value)[:_MAX_DETAIL_STRING]

    result: dict[str, Any] = bound(cleaned)
    return result


def canonical_payload(record: AuditLog) -> dict[str, Any]:
    """The exact content a record's hash commits to. Order-independent, type-stable."""
    return {
        "id": str(record.id),
        "tenant_id": str(record.tenant_id),
        "occurred_at": _iso(record.occurred_at),
        "actor_id": str(record.actor_id) if record.actor_id else None,
        "actor_label": record.actor_label,
        "action": record.action,
        "resource_type": record.resource_type,
        "resource_id": record.resource_id,
        "result": str(record.result),
        "source_ip": record.source_ip,
        "correlation_id": record.correlation_id,
        "details": record.details,
    }


def compute_record_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{prev_hash}\n{canonical}".encode()).hexdigest()


def _chain_tenant(actor: User | str | None, tenant_id: uuid.UUID | None, db: Session) -> uuid.UUID:
    """Which tenant's chain a record belongs to: the actor's, else the explicit or bound tenant,
    else the platform tenant (events before any tenant is known, such as an unknown email)."""
    if isinstance(actor, User):
        return actor.tenant_id
    return tenant_id or bound_tenant(db) or PLATFORM_TENANT_ID


def record(
    db: Session,
    *,
    action: AuditAction,
    result: AuditResult,
    actor: User | str | None,
    ctx: RequestContext,
    resource_type: str | None = None,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
    tenant_id: uuid.UUID | None = None,
) -> AuditLog:
    """Append one audit record in the caller's transaction (commit together or not at all)."""
    chain = _chain_tenant(actor, tenant_id, db)
    with tenant_scope(db, chain):
        db.execute(
            select(func.pg_advisory_xact_lock(func.hashtextextended(str(chain), _AUDIT_LOCK_SEED)))
        )
        prev_hash = (
            db.scalar(
                select(AuditLog.record_hash)
                .where(AuditLog.tenant_id == chain)
                .order_by(AuditLog.seq.desc())
                .limit(1)
            )
            or GENESIS_HASH
        )
        if isinstance(actor, User):
            actor_id: uuid.UUID | None = actor.id
            actor_label = actor.email
        else:
            actor_id, actor_label = None, actor or "anonymous"

        entry = AuditLog(
            id=uuid.uuid4(),
            tenant_id=chain,
            occurred_at=utcnow(),
            actor_id=actor_id,
            actor_label=actor_label,
            action=action.value,
            resource_type=resource_type,
            resource_id=resource_id,
            result=result,
            source_ip=ctx.source_ip,
            correlation_id=ctx.correlation_id,
            details=_clean_details(details),
            prev_hash=prev_hash,
        )
        entry.record_hash = compute_record_hash(prev_hash, canonical_payload(entry))
        db.add(entry)
        db.flush()
    return entry


@dataclass(frozen=True)
class ChainVerification:
    records_checked: int
    head_hash: str
    first_break_seq: int | None
    problem: str | None
    # seq of the last record verified (0 for an empty chain). Sequence values can skip numbers
    # (a rolled-back transaction consumes one), so this is not always records_checked.
    head_seq: int = 0

    @property
    def intact(self) -> bool:
        return self.first_break_seq is None


def _iter_records(db: Session, tenant_id: uuid.UUID, batch_size: int = 1000) -> Iterator[AuditLog]:
    last_seq = 0
    while True:
        batch = db.scalars(
            select(AuditLog)
            .where(AuditLog.tenant_id == tenant_id, AuditLog.seq > last_seq)
            .order_by(AuditLog.seq)
            .limit(batch_size)
        ).all()
        if not batch:
            return
        yield from batch
        last_seq = batch[-1].seq


def verify_chain(db: Session, tenant_id: uuid.UUID) -> ChainVerification:
    """Walk one tenant's chain in order. Reports the first record whose link or content is wrong."""
    with tenant_scope(db, tenant_id):
        return _verify(db, tenant_id)


def _verify(db: Session, tenant_id: uuid.UUID) -> ChainVerification:
    expected_prev = GENESIS_HASH
    count = 0
    head_seq = 0
    for entry in _iter_records(db, tenant_id):
        count += 1
        if entry.prev_hash != expected_prev:
            return ChainVerification(
                count, expected_prev, entry.seq, "broken link to previous", head_seq
            )
        if compute_record_hash(entry.prev_hash, canonical_payload(entry)) != entry.record_hash:
            return ChainVerification(
                count, expected_prev, entry.seq, "content does not match hash", head_seq
            )
        expected_prev = entry.record_hash
        head_seq = entry.seq
    return ChainVerification(count, expected_prev, None, None, head_seq)
