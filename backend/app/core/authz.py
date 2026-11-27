"""Authentication and authorization dependencies (ADR-0003, spec §27-28).

Every route declares exactly one of:
  * ``Depends(public_endpoint)``      — intentionally reachable without a session;
  * ``Depends(authenticated_setup)``  — any signed-in user, even mid-setup (finish-setup flows);
  * ``Depends(require_permission(P))`` — signed-in, setup complete, and the role holds ``P``.
Routes name a permission, never a role: the role-to-permission mapping lives only in
app/security/permissions.py. A test walks the route table and fails if any route declares none of
these, then calls every permission-guarded route as every role and checks that exactly the roles
without the permission are refused (tests/security/test_route_declarations.py).

The access token only *identifies* the caller. On every request the session is loaded and checked
(revocation is immediate) and the role is read from the database (role changes apply at once).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.deps import token_service
from app.core.errors import ApiError
from app.core.request_context import request_context
from app.core.routes import route_template
from app.core.throttling import audit_refusal, rate_limiter
from app.db.session import get_db
from app.db.tenancy import bind_tenant
from app.models.audit import AuditResult
from app.models.session import AuthSession
from app.models.user import ROLES_REQUIRING_MFA, User
from app.security.permissions import Permission, has_permission, permissions_for
from app.security.rate_limit import API_REQUESTS_PER_USER, rate_limited
from app.security.tokens import InvalidTokenError, TokenService, TokenType
from app.services import audit

_BEARER = re.compile(r"^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$")


class PendingStep(StrEnum):
    PASSWORD_CHANGE = "password_change"  # noqa: S105 - step name, not a secret  # nosec B105
    MFA_ENROLLMENT = "mfa_enrollment"


@dataclass(frozen=True)
class Principal:
    user: User
    session: AuthSession
    pending: frozenset[PendingStep]

    def can(self, permission: Permission) -> bool:
        """Object-level checks in services use this, never the role."""
        return has_permission(self.user.role, permission)

    @property
    def permissions(self) -> frozenset[Permission]:
        return permissions_for(self.user.role)


def pending_steps(user: User) -> frozenset[PendingStep]:
    """Setup the account must finish before it can use anything beyond the setup endpoints."""
    pending: set[PendingStep] = set()
    if user.must_change_password:
        pending.add(PendingStep.PASSWORD_CHANGE)
    if user.role in ROLES_REQUIRING_MFA and not user.mfa_enabled:
        pending.add(PendingStep.MFA_ENROLLMENT)
    return frozenset(pending)


def unauthorized() -> ApiError:
    return ApiError(
        401, "unauthorized", "Authentication required", headers={"WWW-Authenticate": "Bearer"}
    )


def public_endpoint() -> None:
    """Marker dependency: this route is deliberately reachable without authentication."""


def authenticated_setup(
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
    tokens: TokenService = Depends(token_service),  # noqa: B008
) -> Principal:
    """Any valid session, including one that still has setup steps pending."""
    match = _BEARER.fullmatch(request.headers.get("authorization", ""))
    if not match:
        raise unauthorized()
    try:
        claims = tokens.decode(match.group(1), TokenType.ACCESS)
    except InvalidTokenError:
        raise unauthorized() from None

    # Bind the token's tenant before loading anything: row-level security then confines this
    # request, every query in it, to that tenant. A forged `tid` cannot help: the token is signed,
    # and the session lookup below finds nothing outside the bound tenant.
    bind_tenant(db, claims.tenant_id)
    session = db.get(AuthSession, claims.session_id)
    now = utcnow()
    if (
        session is None
        or session.revoked_at is not None
        or session.expires_at <= now
        or session.user_id != claims.subject
        or session.tenant_id != claims.tenant_id
    ):
        raise unauthorized()
    user = session.user
    if not user.is_active or (user.mfa_enabled and not session.mfa_verified):
        raise unauthorized()

    # Per-user request limit (ADR-0005): a stolen token cannot be used to scrape at machine speed.
    count = rate_limiter(request).consume(API_REQUESTS_PER_USER, str(user.id))
    if count.exceeded:
        if count.first_refusal(counts_failures=False):
            audit_refusal(db, request_context(request), API_REQUESTS_PER_USER, count, actor=user)
        raise rate_limited(count.retry_after)
    return Principal(user=user, session=session, pending=pending_steps(user))


def signed_in(
    principal: Principal = Depends(authenticated_setup),  # noqa: B008
) -> Principal:
    """Any role, setup complete: for a caller's own resources, where the service then does the
    object-level check (e.g. reading your own user record)."""
    if principal.pending:
        steps = ", ".join(sorted(step.value for step in principal.pending))
        raise ApiError(403, "setup_required", f"Complete account setup first: {steps}")
    return principal


def require_permission(permission: Permission) -> Callable[..., Principal]:
    """Dependency factory: signed in, setup complete, and the caller's role holds `permission`.

    Factories are cached per permission, so every route guarded by the same permission shares one
    dependency (and FastAPI resolves it once per request).
    """
    return _permission_dependency(Permission(permission))


def _deny(request: Request, db: Session, principal: Principal, permission: Permission) -> ApiError:
    audit.record(
        db,
        action=audit.AuditAction.ACCESS_DENIED,
        result=AuditResult.DENIED,
        actor=principal.user,
        ctx=request_context(request),
        resource_type="endpoint",
        # Full template ("/api/v1/users/{user_id}"), not the router-relative path.
        resource_id=f"{request.method} {route_template(request) or request.url.path}",
        details={"role": principal.user.role, "required": permission.value},
    )
    db.commit()
    return ApiError(403, "forbidden", "You do not have permission to perform this action")


_DEPENDENCIES: dict[Permission, Callable[..., Principal]] = {}


def _permission_dependency(permission: Permission) -> Callable[..., Principal]:
    cached = _DEPENDENCIES.get(permission)
    if cached is not None:
        return cached

    def dependency(
        request: Request,
        principal: Principal = Depends(signed_in),  # noqa: B008
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Principal:
        if not principal.can(permission):
            raise _deny(request, db, principal, permission)
        return principal

    dependency.__name__ = f"require_{permission.value.replace(':', '_')}"
    dependency.required_permission = permission  # type: ignore[attr-defined]  # route sweep
    _DEPENDENCIES[permission] = dependency
    return dependency


def required_permission(call: object) -> Permission | None:
    """The permission a dependency enforces, if it is a ``require_permission`` dependency."""
    found = getattr(call, "required_permission", None)
    return found if isinstance(found, Permission) else None


def _is_declaration(call: object) -> bool:
    return (
        call is public_endpoint
        or call is authenticated_setup
        or call is signed_in
        or required_permission(call) is not None
    )


# Read by tests/security/test_route_declarations.py: a route must depend on one of these.
ACCESS_DECLARATIONS = _is_declaration
