"""User administration (ADMIN only) and object-level access to user records.

Safety rules enforced here, not just in the UI:
- An administrator cannot demote or deactivate themselves (no accidental self-lockout).
- The last active ADMIN cannot be demoted or deactivated (the platform always has an owner).
- Changing someone's role or deactivating them ends all their sessions immediately.
- Deleting a user removes the account and its credentials (sessions, refresh tokens, recovery
  codes). The audit log keeps their history: it records the actor's ID and email
  as plain values, not a link to the account, so deletion never breaks the hash chain.
- There is no email path (ADR-0028). A new account, or a forgotten password, gets a generated
  temporary password that the administrator is shown once and hands over. It is stored only as
  a hash, never logged or audited, stops working after temporary_password_ttl_seconds, and must
  be replaced at first sign-in. Admins never choose another user's password.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from app.core.authz import Principal
from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import ApiError
from app.models.approval import ApprovalRequest
from app.models.audit import AuditResult
from app.models.session import AuthSession, MfaRecoveryCode, RefreshToken
from app.models.user import Role, User
from app.schemas.approvals import ApprovalOut
from app.schemas.users import TemporaryPasswordIssued, UserCreate, UserOut, UserUpdate
from app.security.passwords import PasswordHasher, generate_temporary_password
from app.security.permissions import Permission, roles_with
from app.services import audit
from app.services.approvals import ApprovalAction, ApprovalService, Executor
from app.services.audit import AuditAction, RequestContext

# Roles that can manage accounts; at least one active holder must always remain.
_ACCOUNT_MANAGERS = roles_with(Permission.USERS_MANAGE)


def not_found() -> ApiError:
    return ApiError(404, "not_found", "Not Found")


def to_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        must_change_password=user.must_change_password,
        temporary_password_expires_at=user.temporary_password_expires_at,
        locked=user.locked_until is not None and user.locked_until > utcnow(),
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


class UserService:
    def __init__(
        self, *, db: Session, settings: Settings, hasher: PasswordHasher, ctx: RequestContext
    ) -> None:
        self.db = db
        self.settings = settings
        self.hasher = hasher
        self.ctx = ctx

    def _audit(
        self, action: AuditAction, actor: User, target: User | uuid.UUID, **details: object
    ) -> None:
        target_id = target.id if isinstance(target, User) else target
        audit.record(
            self.db,
            action=action,
            result=AuditResult.SUCCESS,
            actor=actor,
            ctx=self.ctx,
            resource_type="user",
            resource_id=str(target_id),
            details=dict(details),
        )

    def _revoke_sessions(self, user: User, reason: str) -> None:
        self.db.execute(
            update(AuthSession)
            .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=utcnow(), revoked_reason=reason)
        )

    def _active_account_manager_count(self) -> int:
        """Active accounts whose role holds users:manage: the people who can fix any account."""
        return (
            self.db.scalar(
                select(func.count())
                .select_from(User)
                .where(User.role.in_(_ACCOUNT_MANAGERS), User.is_active)
            )
            or 0
        )

    # --- reads ----------------------------------------------------------------------------

    def list_users(self) -> list[UserOut]:
        return [to_out(u) for u in self.db.scalars(select(User).order_by(User.email)).all()]

    def get_user(self, principal: Principal, user_id: uuid.UUID) -> UserOut:
        """Object-level authorization (OWASP API1): users:read sees anyone; others see only
        themselves. Anything else is "not found", so IDs of other users cannot be probed."""
        if not principal.can(Permission.USERS_READ) and principal.user.id != user_id:
            audit.record(
                self.db,
                action=AuditAction.ACCESS_DENIED,
                result=AuditResult.DENIED,
                actor=principal.user,
                ctx=self.ctx,
                resource_type="user",
                resource_id=str(user_id),
                details={"reason": "not_owner"},
            )
            self.db.commit()
            raise not_found()
        user = self.db.get(User, user_id)
        if user is None:
            raise not_found()
        return to_out(user)

    # --- writes ---------------------------------------------------------------------------

    def _issue_temporary_password(self, user: User) -> tuple[str, datetime]:
        """Give the account a new temporary password. Returned once; only its hash is kept."""
        password = generate_temporary_password()
        expires_at = utcnow() + timedelta(seconds=self.settings.temporary_password_ttl_seconds)
        user.password_hash = self.hasher.hash(password)
        user.password_changed_at = utcnow()
        user.must_change_password = True
        user.temporary_password_expires_at = expires_at
        user.failed_login_count = 0
        user.locked_until = None
        return password, expires_at

    def create_user(self, principal: Principal, body: UserCreate) -> TemporaryPasswordIssued:
        email = str(body.email).strip().lower()
        # Emails are unique across tenants (sign-in finds the tenant from the email), so the check
        # must see every tenant: row-level security would hide another tenant's user.
        taken = self.db.execute(
            text("SELECT 1 FROM palisade.login_lookup(:email)"), {"email": email}
        ).first()
        if taken is not None:
            raise ApiError(409, "email_in_use", "A user with this email already exists.")
        if body.role in _ACCOUNT_MANAGERS:
            raise ApiError(
                409,
                "approval_required",
                "Create the account with another role, then request the role change: "
                "granting account management needs a second approver.",
            )
        user = User(
            tenant_id=principal.user.tenant_id,
            email=email,
            display_name=body.display_name,
            role=body.role,
        )
        password, expires_at = self._issue_temporary_password(user)
        self.db.add(user)
        self.db.flush()
        # The password itself is never audited: only that one was issued, and until when.
        self._audit(
            AuditAction.USER_CREATED,
            principal.user,
            user,
            email=email,
            role=body.role,
            temporary_password_expires_at=expires_at.isoformat(),
        )
        self.db.commit()
        return TemporaryPasswordIssued(
            user=to_out(user), temporary_password=password, expires_at=expires_at
        )

    def reset_password(self, principal: Principal, user_id: uuid.UUID) -> TemporaryPasswordIssued:
        """For a user who forgot their password: a new temporary one, and every session ends."""
        if user_id == principal.user.id:
            raise ApiError(
                409, "self_password_reset", "Change your own password in Settings instead."
            )
        user = self.db.get(User, user_id, with_for_update=True)
        if user is None:
            raise not_found()
        password, expires_at = self._issue_temporary_password(user)
        self._revoke_sessions(user, "password_reset")
        self._audit(
            AuditAction.USER_PASSWORD_RESET,
            principal.user,
            user,
            temporary_password_expires_at=expires_at.isoformat(),
        )
        self.db.commit()
        return TemporaryPasswordIssued(
            user=to_out(user), temporary_password=password, expires_at=expires_at
        )

    def _approvals(self) -> ApprovalService:
        return ApprovalService(db=self.db, settings=self.settings, ctx=self.ctx)

    def update_user(
        self, principal: Principal, user_id: uuid.UUID, body: UserUpdate
    ) -> UserOut | ApprovalOut:
        user = self.db.get(User, user_id, with_for_update=True)
        if user is None:
            raise not_found()
        changes = body.model_dump(exclude_none=True, exclude={"reason"})
        if not changes:
            return to_out(user)

        granting = (
            "role" in changes
            and Role(changes["role"]) in _ACCOUNT_MANAGERS
            and user.role not in _ACCOUNT_MANAGERS
        )
        if granting:
            # Four eyes (ADR-0005): the grant becomes a request a second administrator decides.
            if set(changes) != {"role"}:
                raise ApiError(
                    422,
                    "change_role_alone",
                    "Change the role on its own: granting account management needs approval.",
                )
            approvals = self._approvals()
            request = approvals.request(
                principal,
                ApprovalAction.GRANT_ACCOUNT_MANAGEMENT,
                target_type="user",
                target_id=user.id,
                target_label=user.email,
                payload={"role": Role(changes["role"]).value, "previous_role": user.role.value},
                reason=body.reason,
            )
            return approvals.to_out(principal, request)
        return self._apply_update(principal.user, user, changes)

    def _apply_update(
        self,
        actor: User,
        user: User,
        changes: dict[str, object],
        approval: ApprovalRequest | None = None,
    ) -> UserOut:
        """Apply checked changes. Under an approval the caller commits: the change, its audit
        record and the closed request then commit together or not at all."""
        is_self = user.id == actor.id
        demoting = "role" in changes and changes["role"] != user.role
        deactivating = changes.get("is_active") is False and user.is_active
        if is_self and (demoting or deactivating):
            raise ApiError(409, "self_lockout", "You can't remove your own administrator access.")
        losing_manage = deactivating or (
            demoting and Role(str(changes["role"])) not in _ACCOUNT_MANAGERS
        )
        if (
            user.role in _ACCOUNT_MANAGERS
            and losing_manage
            and self._active_account_manager_count() <= 1
        ):
            raise ApiError(409, "last_admin", "At least one active administrator must remain.")

        before = {k: getattr(user, k) for k in changes}
        for key, value in changes.items():
            setattr(user, key, value)
        if demoting or deactivating:
            self._revoke_sessions(user, "role_changed" if demoting else "deactivated")
        extra: dict[str, object] = {}
        if approval is not None:
            extra = {"approval_id": str(approval.id), "requested_by": approval.requested_by_label}
        self._audit(
            AuditAction.USER_UPDATED,
            actor,
            user,
            before={k: str(v) for k, v in before.items()},
            after={k: str(v) for k, v in changes.items()},
            **extra,
        )
        if approval is None:
            self.db.commit()
        return to_out(user)

    def reset_mfa(
        self, principal: Principal, user_id: uuid.UUID, reason: str | None = None
    ) -> UserOut | ApprovalOut:
        """For a user who lost their authenticator and recovery codes. They must re-enroll.

        For an account manager this is the classic takeover path (talk the help desk into
        removing MFA, then reset the password), so it needs a second approver (ADR-0005).
        """
        if user_id == principal.user.id:
            raise ApiError(409, "self_mfa_reset", "Use one of your recovery codes instead.")
        user = self.db.get(User, user_id, with_for_update=True)
        if user is None:
            raise not_found()
        if user.role in _ACCOUNT_MANAGERS:
            approvals = self._approvals()
            request = approvals.request(
                principal,
                ApprovalAction.RESET_ACCOUNT_MANAGER_MFA,
                target_type="user",
                target_id=user.id,
                target_label=user.email,
                payload={},
                reason=reason,
            )
            return approvals.to_out(principal, request)
        return self._apply_mfa_reset(principal.user, user)

    def _apply_mfa_reset(
        self, actor: User, user: User, approval: ApprovalRequest | None = None
    ) -> UserOut:
        user.mfa_enabled = False
        user.mfa_secret = None
        user.mfa_pending_secret = None
        user.mfa_last_used_step = None
        self.db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
        self._revoke_sessions(user, "mfa_reset")
        extra: dict[str, object] = {}
        if approval is not None:
            extra = {"approval_id": str(approval.id), "requested_by": approval.requested_by_label}
        self._audit(AuditAction.USER_MFA_RESET, actor, user, **extra)
        if approval is None:  # under an approval the caller commits (see _apply_update)
            self.db.commit()
        return to_out(user)

    # --- approved actions (ApprovalService runs these once a second person approves) -------

    def approval_executors(self) -> dict[ApprovalAction, Executor]:
        return {
            ApprovalAction.GRANT_ACCOUNT_MANAGEMENT: self._execute_grant,
            ApprovalAction.RESET_ACCOUNT_MANAGER_MFA: self._execute_mfa_reset,
        }

    def _approved_target(self, request: ApprovalRequest) -> User:
        user = self.db.get(User, request.target_id, with_for_update=True)
        if user is None:
            raise ApiError(409, "target_missing", "The account no longer exists.")
        return user

    def _execute_grant(self, request: ApprovalRequest, approver: User) -> None:
        user = self._approved_target(request)
        role = Role(request.payload["role"])
        if role not in _ACCOUNT_MANAGERS:  # pragma: no cover - only such payloads are created
            raise ApiError(409, "invalid_request", "The requested role does not need approval.")
        if user.role.value != request.payload.get("previous_role"):
            raise ApiError(409, "target_changed", "The account's role changed after the request.")
        if not user.is_active:
            raise ApiError(409, "target_inactive", "The account has been deactivated.")
        self._apply_update(approver, user, {"role": role}, approval=request)

    def _execute_mfa_reset(self, request: ApprovalRequest, approver: User) -> None:
        user = self._approved_target(request)
        self._apply_mfa_reset(approver, user, approval=request)

    def delete_user(self, principal: Principal, user_id: uuid.UUID) -> None:
        """Permanently remove an account and every credential tied to it.

        Deactivation is the reversible option; deletion is for accounts that should not exist
        (one created by mistake, a departed user after review). The audit trail is kept.
        """
        if user_id == principal.user.id:
            raise ApiError(409, "self_delete", "You can't delete your own account.")
        user = self.db.get(User, user_id, with_for_update=True)
        if user is None:
            raise not_found()
        if (
            user.role in _ACCOUNT_MANAGERS
            and user.is_active
            and self._active_account_manager_count() <= 1
        ):
            raise ApiError(409, "last_admin", "At least one active administrator must remain.")

        snapshot = {"email": user.email, "display_name": user.display_name, "role": user.role}
        sessions = select(AuthSession.id).where(AuthSession.user_id == user.id)
        # Children first: these tables reference the user (or their sessions) by foreign key.
        self.db.execute(delete(RefreshToken).where(RefreshToken.session_id.in_(sessions)))
        self.db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
        self.db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
        self.db.delete(user)
        self._audit(AuditAction.USER_DELETED, principal.user, user_id, **snapshot)
        self.db.commit()
