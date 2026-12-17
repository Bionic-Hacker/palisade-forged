"""Risk exceptions: asking, granting, revoking, reading (ADR-0014).

The rules, checked when the exception is asked for and again when it is approved (the finding may
have changed in between):

* the finding is open: a fixed finding needs no exception;
* it is not in the forensic-triage tier: an exploited CVE that gives total control is never
  waved through, it is patched and the host is checked;
* the length is within the limit: ``exception_max_days`` (90 by default), and only
  ``exception_max_days_kev`` (14) when CISA lists the CVE as exploited; the database refuses more
  than 180 whatever the settings say;
* the finding has no exception in force, and no request waiting (one per finding);
* the reason says something (20 characters at least).

The approval workflow (ADR-0005) supplies the four eyes: a different person, holding
``exceptions:approve``, approves within the approval window. Approval runs ``_grant``, which
starts the clock then. Anyone holding ``exceptions:approve`` may revoke an exception early: it
only tightens. Nothing renews one: after it ends, a new exception is a new request.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.orm import Session

from app.core.authz import Principal
from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import ApiError
from app.core.remediation import Tier
from app.models.approval import ApprovalRequest
from app.models.audit import AuditResult
from app.models.finding import (
    LISTED_KINDS,
    Finding,
    FindingNetwork,
    FindingStatus,
    FindingVulnerability,
)
from app.models.intel import CveIntel
from app.models.risk_exception import ExceptionStatus, RiskException
from app.models.user import User
from app.schemas.approvals import ApprovalOut
from app.schemas.exceptions import (
    ExceptionCounts,
    ExceptionList,
    ExceptionOut,
    ExceptionRequest,
    ExceptionSummary,
)
from app.services import audit
from app.services.approvals import ApprovalAction, ApprovalService, Executor
from app.services.audit import AuditAction, RequestContext


def active_condition(now: datetime) -> ColumnElement[bool]:
    """SQL: this exception is in force at ``now``."""
    return and_(RiskException.revoked_at.is_(None), RiskException.expires_at > now)


def summary(e: RiskException, now: datetime) -> ExceptionSummary:
    return ExceptionSummary(
        id=e.id,
        status=e.status_at(now),
        granted_at=e.granted_at,
        expires_at=e.expires_at,
        days=e.days,
        reason=e.reason,
        requested_by=e.requested_by_label,
        approved_by=e.approved_by_label,
        revoked_at=e.revoked_at,
        revoked_by=e.revoked_by_label,
        revoke_reason=e.revoke_reason,
    )


class ExceptionService:
    def __init__(self, *, db: Session, settings: Settings, ctx: RequestContext) -> None:
        self.db = db
        self.settings = settings
        self.ctx = ctx

    # --- the rules ------------------------------------------------------------------------

    def _finding(self, finding_id: uuid.UUID, *, lock: bool) -> tuple[Finding, str | None, bool]:
        query = (
            select(Finding, FindingVulnerability.cve, CveIntel.kev)
            # Outer: a network result without a CVE has none, and can be excepted (ADR-0020).
            .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
            .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
            .where(
                Finding.id == finding_id,
                Finding.kind.in_(LISTED_KINDS),  # package, network, or without a CVE
            )
        )
        if lock:
            query = query.with_for_update(of=Finding)
        row = self.db.execute(query).first()
        if row is None:
            raise ApiError(404, "not_found", "Vulnerability not found")
        finding, cve, kev = row
        return finding, cve, bool(kev)

    def max_days(self, kev: bool) -> int:
        return self.settings.exception_max_days_kev if kev else self.settings.exception_max_days

    def _check(self, finding: Finding, kev: bool, days: int) -> None:
        if finding.status is not FindingStatus.OPEN:
            raise ApiError(409, "finding_resolved", "This finding is resolved: nothing to except.")
        if finding.forensic_triage or finding.remediation_tier == Tier.TRIAGE_3D.value:
            raise ApiError(
                409,
                "triage_not_exceptable",
                "This finding needs forensic triage: an exploited CVE giving total control is "
                "patched and the host checked, never excepted.",
            )
        limit = self.max_days(kev)
        if days > limit:
            raise ApiError(
                422,
                "exception_too_long",
                f"At most {limit} days"
                + (" for a CVE in CISA KEV." if kev else ".")
                + " Ask again when it ends if the risk still has to be carried.",
            )
        now = utcnow()
        if self.db.scalar(
            select(RiskException.id).where(
                RiskException.finding_id == finding.id, active_condition(now)
            )
        ):
            raise ApiError(
                409, "exception_in_force", "This finding already has an exception in force."
            )

    # --- asking ---------------------------------------------------------------------------

    def request(
        self, principal: Principal, finding_id: uuid.UUID, body: ExceptionRequest
    ) -> ApprovalOut:
        finding, cve, kev = self._finding(finding_id, lock=True)
        self._check(finding, kev, body.days)
        approvals = ApprovalService(db=self.db, settings=self.settings, ctx=self.ctx)
        host = finding.host_name or "an unknown host"
        subject = cve or finding.title  # a result without a CVE is named by its test (ADR-0020)
        request = approvals.request(
            principal,
            ApprovalAction.RISK_EXCEPTION,
            target_type="finding",
            target_id=finding.id,
            target_label=f"{subject} on {host}"[:254],
            payload={
                "cve": cve,
                "title": None if cve else finding.title[:300],
                "host": host,
                "days": body.days,
                "kev": kev,
                "tier": finding.remediation_tier,
                "due_at": finding.due_at.isoformat() if finding.due_at else None,
            },
            reason=body.reason,
        )
        return approvals.to_out(principal, request)

    # --- granting (runs when the request is approved) -------------------------------------

    def approval_executors(self) -> dict[ApprovalAction, Executor]:
        return {ApprovalAction.RISK_EXCEPTION: self._grant}

    def _grant(self, request: ApprovalRequest, approver: User) -> None:
        finding, cve, kev = self._finding(request.target_id, lock=True)
        days = int(request.payload["days"])
        self._check(finding, kev, days)  # again: the finding or the CVE may have changed
        now = utcnow()
        exception = RiskException(
            id=uuid.uuid4(),
            tenant_id=finding.tenant_id,
            finding_id=finding.id,
            approval_id=request.id,
            reason=request.reason or "",
            days=days,
            granted_at=now,
            expires_at=now + timedelta(days=days),
            requested_by_id=request.requested_by_id,
            requested_by_label=request.requested_by_label,
            approved_by_id=approver.id,
            approved_by_label=approver.email,
        )
        self.db.add(exception)
        self.db.flush()
        audit.record(
            self.db,
            action=AuditAction.RISK_EXCEPTION_GRANTED,
            result=AuditResult.SUCCESS,
            actor=approver,
            ctx=self.ctx,
            resource_type="risk_exception",
            resource_id=str(exception.id),
            details={
                "cve": cve,
                "host": finding.host_name,
                "finding_id": str(finding.id),
                "days": days,
                "expires_at": exception.expires_at.isoformat(),
                "kev": kev,
                "tier": finding.remediation_tier,
                "requested_by": request.requested_by_label,
                "approval_id": str(request.id),
            },
        )

    # --- revoking -------------------------------------------------------------------------

    def revoke(self, principal: Principal, exception_id: uuid.UUID, reason: str) -> ExceptionOut:
        exception = self.db.get(RiskException, exception_id, with_for_update=True)
        if exception is None:
            raise ApiError(404, "not_found", "Risk exception not found")
        now = utcnow()
        state = exception.status_at(now)
        if state is not ExceptionStatus.ACTIVE:
            raise ApiError(409, "exception_not_active", f"This exception is already {state.value}.")
        exception.revoked_at = now
        exception.revoked_by_id = principal.user.id
        exception.revoked_by_label = principal.user.email
        exception.revoke_reason = reason
        audit.record(
            self.db,
            action=AuditAction.RISK_EXCEPTION_REVOKED,
            result=AuditResult.SUCCESS,
            actor=principal.user,
            ctx=self.ctx,
            resource_type="risk_exception",
            resource_id=str(exception.id),
            details={"finding_id": str(exception.finding_id), "reason": reason},
        )
        self.db.commit()
        return self.get(exception_id)

    # --- reading --------------------------------------------------------------------------

    def _query(self) -> Any:
        return (
            select(RiskException, Finding, FindingVulnerability, FindingNetwork.port_label)
            .join(Finding, Finding.id == RiskException.finding_id)
            .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
            .outerjoin(FindingNetwork, FindingNetwork.finding_id == Finding.id)
        )

    @staticmethod
    def _out(
        e: RiskException,
        f: Finding,
        v: FindingVulnerability | None,  # None: a network result without a CVE (ADR-0020)
        port: str | None,
        now: datetime,
    ) -> ExceptionOut:
        return ExceptionOut(
            **summary(e, now).model_dump(),
            finding_id=f.id,
            cve=v.cve if v is not None else None,
            title=f.title,
            package_name=v.package_name if v is not None else None,
            port=port,
            host_name=f.host_name,
            finding_status=f.status,
            remediation_tier=Tier(f.remediation_tier) if f.remediation_tier else None,
            due_at=f.due_at,
        )

    def list(self, status: ExceptionStatus | None) -> ExceptionList:
        now = utcnow()
        query = self._query()
        if status is ExceptionStatus.ACTIVE:
            query = query.where(active_condition(now))
        elif status is ExceptionStatus.REVOKED:
            query = query.where(RiskException.revoked_at.is_not(None))
        elif status is ExceptionStatus.EXPIRED:
            query = query.where(RiskException.revoked_at.is_(None), RiskException.expires_at <= now)
        rows = self.db.execute(query.order_by(RiskException.expires_at.asc()).limit(500)).all()

        def count(*where: ColumnElement[bool]) -> int:
            query = select(func.count()).select_from(RiskException).where(*where)
            return self.db.scalar(query) or 0

        return ExceptionList(
            items=[self._out(e, f, v, port, now) for e, f, v, port in rows],
            counts=ExceptionCounts(
                active=count(active_condition(now)),
                expiring_within_7_days=count(
                    active_condition(now), RiskException.expires_at <= now + timedelta(days=7)
                ),
                expired=count(RiskException.revoked_at.is_(None), RiskException.expires_at <= now),
                revoked=count(RiskException.revoked_at.is_not(None)),
            ),
        )

    def get(self, exception_id: uuid.UUID) -> ExceptionOut:
        row = self.db.execute(self._query().where(RiskException.id == exception_id)).first()
        if row is None:
            raise ApiError(404, "not_found", "Risk exception not found")
        exception, finding, vulnerability, port = row
        return self._out(exception, finding, vulnerability, port, utcnow())


def active_by_finding(db: Session, finding_ids: list[uuid.UUID]) -> dict[uuid.UUID, RiskException]:
    """The exception in force for each of these findings, if any."""
    if not finding_ids:
        return {}
    now = utcnow()
    rows = db.scalars(
        select(RiskException).where(
            RiskException.finding_id.in_(finding_ids), active_condition(now)
        )
    )
    return {e.finding_id: e for e in rows}
