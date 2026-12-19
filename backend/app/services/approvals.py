"""Four-eyes approvals for high-risk actions (spec §28, ADR-0005).

Some actions are too dangerous for one person, however trusted: granting account management
(the keys to every other account), resetting the MFA of an account manager (the classic help-
desk takeover), and pausing or disconnecting a live security tool (blinding the monitoring).
For these, asking is not doing. The request is recorded, and a *different* person holding the
approving permission approves it (which performs the action) or rejects it before it expires.

The rules, each enforced here and the first two also by the database:
  * nobody decides their own request (CHECK four_eyes);
  * a decided request never changes again, and what was asked for never changes at all (trigger);
  * nobody decides a request about their own account (no approving your own promotion);
  * at most one open request per action and target;
  * approval re-checks everything at the moment of execution: the requester must still be active
    and still hold the requesting permission, and the target must still be in the state the
    request was made against. Otherwise the request closes as FAILED and nothing happens;
  * requests are visible only to their requester and to people who could decide them; anything
    else answers 404, so request IDs cannot be probed.

New domains add a policy here (risk exceptions since Phase 2, Slice 7; response actions next) and
an executor;
the workflow, the API and the tests stay as they are.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.authz import Principal
from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import ApiError
from app.models.approval import ApprovalRequest, ApprovalStatus
from app.models.audit import AuditResult
from app.models.user import User
from app.schemas.approvals import ApprovalOut, Party
from app.security.permissions import Permission, has_permission
from app.services import audit
from app.services.audit import AuditAction, RequestContext


class ApprovalAction(StrEnum):
    GRANT_ACCOUNT_MANAGEMENT = "user.grant_account_management"
    RESET_ACCOUNT_MANAGER_MFA = "user.reset_account_manager_mfa"
    PAUSE_INTEGRATION = "integration.pause"
    DISCONNECT_INTEGRATION = "integration.disconnect"
    RISK_EXCEPTION = "finding.risk_exception"
    SCAN_SCOPE = "scan.scope"


@dataclass(frozen=True)
class ApprovalPolicy:
    action: ApprovalAction
    description: str
    request_permission: Permission
    approve_permission: Permission


POLICIES: Mapping[ApprovalAction, ApprovalPolicy] = MappingProxyType(
    {
        ApprovalAction.GRANT_ACCOUNT_MANAGEMENT: ApprovalPolicy(
            ApprovalAction.GRANT_ACCOUNT_MANAGEMENT,
            "Give an account a role that can manage every other account",
            Permission.USERS_MANAGE,
            Permission.USERS_MANAGE,
        ),
        ApprovalAction.RESET_ACCOUNT_MANAGER_MFA: ApprovalPolicy(
            ApprovalAction.RESET_ACCOUNT_MANAGER_MFA,
            "Remove two-factor authentication from an account that manages other accounts",
            Permission.USERS_MANAGE,
            Permission.USERS_MANAGE,
        ),
        # Switching off a live security tool blinds monitoring: the first thing an intruder with
        # an engineer's account would do. A second engineer must agree.
        ApprovalAction.PAUSE_INTEGRATION: ApprovalPolicy(
            ApprovalAction.PAUSE_INTEGRATION,
            "Pause a live security tool: Palisade Forged stops collecting from it",
            Permission.INTEGRATIONS_MANAGE,
            Permission.INTEGRATIONS_MANAGE,
        ),
        ApprovalAction.DISCONNECT_INTEGRATION: ApprovalPolicy(
            ApprovalAction.DISCONNECT_INTEGRATION,
            "Disconnect a live security tool for good and destroy its stored credential",
            Permission.INTEGRATIONS_MANAGE,
            Permission.INTEGRATIONS_MANAGE,
        ),
        # Not meeting a remediation deadline is the organisation's decision, not the
        # requester's: the vulnerability programme's owner approves it (ADR-0014).
        ApprovalAction.RISK_EXCEPTION: ApprovalPolicy(
            ApprovalAction.RISK_EXCEPTION,
            "Accept the risk of a finding for a fixed time: its deadline is paused until then",
            Permission.EXCEPTIONS_REQUEST,
            Permission.EXCEPTIONS_APPROVE,
        ),
        # Palisade sends scan traffic only where two people agreed it may (ADR-0023).
        ApprovalAction.SCAN_SCOPE: ApprovalPolicy(
            ApprovalAction.SCAN_SCOPE,
            "Let Palisade scan these networks, at these hours, with Greenbone",
            Permission.SCANS_CONFIGURE,
            Permission.SCANS_CONFIGURE,
        ),
    }
)

# Runs an approved request. Raises ApiError if the action can no longer run; must not change
# anything before it is sure it can (the approval then closes as FAILED).
Executor = Callable[[ApprovalRequest, User], None]


def not_found() -> ApiError:
    return ApiError(404, "not_found", "Approval request not found")


class ApprovalService:
    def __init__(
        self,
        *,
        db: Session,
        settings: Settings,
        ctx: RequestContext,
        executors: Mapping[ApprovalAction, Executor] | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.ctx = ctx
        self.executors = executors or {}

    # --- helpers --------------------------------------------------------------------------

    def _audit(
        self,
        action: AuditAction,
        actor: User,
        request: ApprovalRequest,
        result: AuditResult = AuditResult.SUCCESS,
        **details: object,
    ) -> None:
        audit.record(
            self.db,
            action=action,
            result=result,
            actor=actor,
            ctx=self.ctx,
            resource_type="approval_request",
            resource_id=str(request.id),
            details={
                "approval_action": request.action,
                "target_id": str(request.target_id),
                **details,
            },
        )

    @staticmethod
    def _decidable_actions(principal: Principal) -> list[str]:
        return [p.action.value for p in POLICIES.values() if principal.can(p.approve_permission)]

    @staticmethod
    def _is_expired(request: ApprovalRequest) -> bool:
        return request.status is ApprovalStatus.PENDING and request.expires_at <= utcnow()

    def _can_decide(self, principal: Principal, request: ApprovalRequest) -> bool:
        policy = POLICIES.get(ApprovalAction(request.action))
        return (
            policy is not None
            and principal.can(policy.approve_permission)
            and principal.user.id != request.requested_by_id
            and principal.user.id != request.target_id
        )

    def _visible(self, principal: Principal, request: ApprovalRequest) -> bool:
        return request.requested_by_id == principal.user.id or (
            request.action in self._decidable_actions(principal)
        )

    def to_out(self, principal: Principal, request: ApprovalRequest) -> ApprovalOut:
        expired = self._is_expired(request)
        status = ApprovalStatus.EXPIRED if expired else request.status
        decided_by = (
            Party(id=request.decided_by_id, label=request.decided_by_label or "")
            if request.decided_by_id is not None
            else None
        )
        return ApprovalOut(
            id=request.id,
            action=request.action,
            description=POLICIES[ApprovalAction(request.action)].description,
            target_type=request.target_type,
            target_id=request.target_id,
            target_label=request.target_label,
            payload=request.payload,
            reason=request.reason,
            status=status,
            requested_by=Party(id=request.requested_by_id, label=request.requested_by_label),
            requested_at=request.requested_at,
            expires_at=request.expires_at,
            decided_by=decided_by,
            decided_at=request.decided_at,
            decision_note=request.decision_note,
            can_decide=status is ApprovalStatus.PENDING and self._can_decide(principal, request),
            can_cancel=status is ApprovalStatus.PENDING
            and request.requested_by_id == principal.user.id,
        )

    def _close(
        self,
        request: ApprovalRequest,
        status: ApprovalStatus,
        decider: User | None,
        note: str | None,
    ) -> None:
        request.status = status
        request.decided_at = utcnow()
        request.decision_note = note
        if decider is not None:
            request.decided_by_id = decider.id
            request.decided_by_label = decider.email

    def _load_for_decision(self, principal: Principal, request_id: uuid.UUID) -> ApprovalRequest:
        request = self.db.get(ApprovalRequest, request_id, with_for_update=True)
        if request is None or not self._visible(principal, request):
            raise not_found()
        if self._is_expired(request):
            # Recorded by whoever finds it first; the expiry itself has no decider.
            self._close(request, ApprovalStatus.EXPIRED, None, None)
            self._audit(AuditAction.APPROVAL_EXPIRED, principal.user, request)
            self.db.commit()
            raise ApiError(409, "approval_expired", "This request expired before it was decided.")
        if request.status is not ApprovalStatus.PENDING:
            raise ApiError(
                409, "approval_closed", f"This request is already {request.status.value.lower()}."
            )
        return request

    # --- requesting -----------------------------------------------------------------------

    def request(
        self,
        principal: Principal,
        action: ApprovalAction,
        *,
        target_type: str,
        target_id: uuid.UUID,
        target_label: str,
        payload: dict[str, Any],
        reason: str | None,
    ) -> ApprovalRequest:
        policy = POLICIES[action]
        if not principal.can(policy.request_permission):  # routes already require it
            raise ApiError(403, "forbidden", "You do not have permission to perform this action")
        existing = self.db.scalar(
            select(ApprovalRequest).where(
                ApprovalRequest.action == action.value,
                ApprovalRequest.target_id == target_id,
                ApprovalRequest.status == ApprovalStatus.PENDING,
            )
        )
        if existing is not None and not self._is_expired(existing):
            raise ApiError(
                409,
                "approval_pending",
                f"A request for this is already waiting for approval ({existing.id}).",
            )
        if existing is not None:  # expired but not yet closed: close it to free the slot
            self._close(existing, ApprovalStatus.EXPIRED, None, None)
            self._audit(AuditAction.APPROVAL_EXPIRED, principal.user, existing)
            self.db.flush()

        now = utcnow()
        request = ApprovalRequest(
            id=uuid.uuid4(),
            tenant_id=principal.user.tenant_id,
            action=action.value,
            target_type=target_type,
            target_id=target_id,
            target_label=target_label,
            payload=payload,
            reason=reason,
            status=ApprovalStatus.PENDING,
            requested_by_id=principal.user.id,
            requested_by_label=principal.user.email,
            requested_at=now,
            expires_at=now + timedelta(seconds=self.settings.approval_ttl_seconds),
        )
        self.db.add(request)
        self.db.flush()
        self._audit(
            AuditAction.APPROVAL_REQUESTED,
            principal.user,
            request,
            payload=payload,
            expires_at=request.expires_at.isoformat(),
        )
        self.db.commit()
        return request

    # --- reading --------------------------------------------------------------------------

    def list(self, principal: Principal, status: ApprovalStatus | None) -> list[ApprovalOut]:
        query = (
            select(ApprovalRequest)
            .where(
                or_(
                    ApprovalRequest.requested_by_id == principal.user.id,
                    ApprovalRequest.action.in_(self._decidable_actions(principal)),
                )
            )
            .order_by(ApprovalRequest.requested_at.desc())
            .limit(200)
        )
        items = [self.to_out(principal, r) for r in self.db.scalars(query)]
        # Filter on the effective status, so an expired request is never listed as pending.
        return items if status is None else [i for i in items if i.status is status]

    def get(self, principal: Principal, request_id: uuid.UUID) -> ApprovalOut:
        request = self.db.get(ApprovalRequest, request_id)
        if request is None or not self._visible(principal, request):
            raise not_found()
        return self.to_out(principal, request)

    # --- deciding -------------------------------------------------------------------------

    def approve(self, principal: Principal, request_id: uuid.UUID, note: str | None) -> ApprovalOut:
        request = self._load_for_decision(principal, request_id)
        self._require_decider(principal, request)
        requester = self.db.get(User, request.requested_by_id)
        policy = POLICIES[ApprovalAction(request.action)]
        try:
            if requester is None or not requester.is_active:
                raise ApiError(
                    409, "requester_inactive", "The requester's account is no longer active."
                )
            if not has_permission(requester.role, policy.request_permission):
                raise ApiError(
                    409, "requester_lost_permission", "The requester can no longer ask for this."
                )
            executor = self.executors.get(ApprovalAction(request.action))
            if executor is None:  # pragma: no cover - guarded by test_every_policy_has_an_executor
                raise ApiError(409, "approval_unsupported", "This request cannot be carried out.")
            executor(request, principal.user)
        except ApiError as exc:
            # Nothing the executor did may survive; then record the failure on its own.
            self.db.rollback()
            reloaded = self.db.get(ApprovalRequest, request_id, with_for_update=True)
            if reloaded is None:  # pragma: no cover - the row cannot vanish (no DELETE grant)
                raise not_found() from None
            self._close(reloaded, ApprovalStatus.FAILED, principal.user, exc.code)
            self._audit(
                AuditAction.APPROVAL_FAILED,
                principal.user,
                reloaded,
                AuditResult.FAILURE,
                reason=exc.code,
            )
            self.db.commit()
            raise ApiError(
                409, "approval_failed", f"Approved, but it could not be carried out: {exc.message}"
            ) from None
        self._close(request, ApprovalStatus.APPROVED, principal.user, note)
        self._audit(
            AuditAction.APPROVAL_APPROVED,
            principal.user,
            request,
            requested_by=request.requested_by_label,
        )
        self.db.commit()
        return self.to_out(principal, request)

    def reject(self, principal: Principal, request_id: uuid.UUID, note: str) -> ApprovalOut:
        request = self._load_for_decision(principal, request_id)
        self._require_decider(principal, request)
        self._close(request, ApprovalStatus.REJECTED, principal.user, note)
        self._audit(AuditAction.APPROVAL_REJECTED, principal.user, request, note=note)
        self.db.commit()
        return self.to_out(principal, request)

    def cancel(self, principal: Principal, request_id: uuid.UUID) -> ApprovalOut:
        request = self._load_for_decision(principal, request_id)
        if request.requested_by_id != principal.user.id:
            raise ApiError(403, "not_requester", "Only the requester can withdraw a request.")
        # A withdrawal has no decider: four eyes forbid recording the requester as one.
        self._close(request, ApprovalStatus.CANCELLED, None, "withdrawn by the requester")
        self._audit(AuditAction.APPROVAL_CANCELLED, principal.user, request)
        self.db.commit()
        return self.to_out(principal, request)

    def _require_decider(self, principal: Principal, request: ApprovalRequest) -> None:
        if principal.user.id == request.requested_by_id:
            raise ApiError(409, "self_approval", "Someone else has to decide your request.")
        if principal.user.id == request.target_id:
            raise ApiError(
                409, "conflict_of_interest", "You can't decide a request about your own account."
            )
        if not self._can_decide(principal, request):
            raise ApiError(403, "forbidden", "You do not have permission to perform this action")
