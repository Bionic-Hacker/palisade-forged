"""Authentication endpoints (ADR-0003).

Cookie-bearing endpoints (anything that sets or reads the refresh cookie, and the public flows
around it) require a same-origin request: an allowed `Origin` header plus a custom header that
cross-site forms cannot send. The refresh cookie is `__Host-` prefixed, HttpOnly, Secure and
SameSite=Strict, so browsers never send it cross-site in the first place.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session, object_session

from app.core.authz import Principal, authenticated_setup, pending_steps, public_endpoint
from app.core.config import Settings
from app.core.deps import app_settings, mfa_service, password_hasher, token_service
from app.core.errors import ApiError
from app.core.request_context import request_context
from app.core.throttling import audit_refusal, client_ip, rate_limiter
from app.db.session import get_db
from app.models.tenant import PLATFORM_TENANT_ID, Tenant
from app.models.user import User
from app.schemas.auth import (
    AuthenticatedResponse,
    LoginRequest,
    MfaCodeRequest,
    MfaEnrollmentStartResponse,
    MfaRequiredResponse,
    MfaVerifyRequest,
    PasswordChangeRequest,
    RecoveryCodesResponse,
    TenantSummary,
    UserProfile,
)
from app.security.mfa import MfaService
from app.security.passwords import PasswordHasher
from app.security.permissions import permissions_for
from app.security.rate_limit import (
    LOGIN_FAILURES_PER_ACCOUNT,
    LOGIN_FAILURES_PER_IP,
    MFA_FAILURES_PER_IP,
    REFRESH_FAILURES_PER_IP,
    RateLimiter,
    RateRule,
)
from app.security.tokens import TokenService
from app.services.auth import AuthService, IssuedSession, normalize_email

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE = "__Host-palisade_refresh"
CSRF_HEADER = "X-Palisade-CSRF"


def get_auth_service(
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
    tokens: TokenService = Depends(token_service),  # noqa: B008
    hasher: PasswordHasher = Depends(password_hasher),  # noqa: B008
    mfa: MfaService = Depends(mfa_service),  # noqa: B008
) -> AuthService:
    return AuthService(
        db=db,
        settings=settings,
        tokens=tokens,
        hasher=hasher,
        mfa=mfa,
        ctx=request_context(request),
    )


def require_same_origin(
    request: Request,
    settings: Settings = Depends(app_settings),  # noqa: B008
) -> None:
    """CSRF defense for cookie-authenticated and session-creating endpoints."""
    if (
        request.headers.get("origin") not in settings.public_origins
        or request.headers.get(CSRF_HEADER) != "1"
    ):
        raise ApiError(403, "csrf_rejected", "Request origin not allowed")


# Read by the API inventory to report this control (app.services.api_inventory).
require_same_origin.csrf_protection = True  # type: ignore[attr-defined]


def user_profile(user: User) -> UserProfile:
    session = object_session(user)
    tenant = session.get(Tenant, user.tenant_id) if session is not None else None
    return UserProfile(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        mfa_enabled=user.mfa_enabled,
        pending_steps=sorted(pending_steps(user)),
        permissions=sorted(permissions_for(user.role)),
        tenant=TenantSummary(id=user.tenant_id, slug=tenant.slug, name=tenant.name)
        if tenant is not None
        else None,
    )


def _authenticated(response: Response, issued: IssuedSession) -> AuthenticatedResponse:
    response.set_cookie(
        REFRESH_COOKIE,
        issued.refresh_token,
        max_age=issued.refresh_max_age,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return AuthenticatedResponse(
        access_token=issued.access_token,
        expires_in=issued.expires_in,
        user=user_profile(issued.user),
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(REFRESH_COOKIE, path="/", secure=True, httponly=True, samesite="strict")


SameOrigin = [Depends(public_endpoint), Depends(require_same_origin)]

# (rule, subject, audit actor label)
Limit = tuple[RateRule, str, str | None]


def _limited[T](
    request: Request,
    db: Session,
    limiter: RateLimiter,
    limits: list[Limit],
    is_failure: Callable[[ApiError], bool],
    attempt: Callable[[], T],
) -> T:
    """Run a public credential check under failure-counting rate limits (ADR-0005).

    Refused before the attempt when any limit is used up, so a throttled attacker costs no Argon2
    or TOTP work. A failed attempt counts against every limit; a success counts against none.
    These flows precede knowing a tenant, so refusals are audited in the platform tenant.
    """
    for rule, subject, _ in limits:
        limiter.check(rule, subject)
    try:
        return attempt()
    except ApiError as exc:
        if is_failure(exc):
            ctx = request_context(request)
            for rule, subject, actor in limits:
                count = limiter.record_failure(rule, subject)
                if count.first_refusal(counts_failures=True):
                    audit_refusal(db, ctx, rule, count, actor=actor, tenant_id=PLATFORM_TENANT_ID)
        raise


@router.post(
    "/login",
    response_model=AuthenticatedResponse | MfaRequiredResponse,
    dependencies=SameOrigin,
)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),  # noqa: B008
    settings: Settings = Depends(app_settings),  # noqa: B008
    limiter: RateLimiter = Depends(rate_limiter),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AuthenticatedResponse | MfaRequiredResponse:
    email = normalize_email(body.email)
    outcome = _limited(
        request,
        db,
        limiter,
        [
            (LOGIN_FAILURES_PER_IP, client_ip(request), None),
            (LOGIN_FAILURES_PER_ACCOUNT, email, email),
        ],
        lambda exc: exc.code == "invalid_credentials",
        lambda: service.login(body.email, body.password),
    )
    if outcome.mfa_challenge is not None:
        return MfaRequiredResponse(
            challenge_token=outcome.mfa_challenge, expires_in=settings.mfa_challenge_ttl_seconds
        )
    if outcome.session is None:  # not `assert`: asserts vanish under python -O
        raise RuntimeError("login produced neither a session nor an MFA challenge")
    return _authenticated(response, outcome.session)


@router.post("/mfa/verify", response_model=AuthenticatedResponse, dependencies=SameOrigin)
def verify_mfa(
    body: MfaVerifyRequest,
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),  # noqa: B008
    limiter: RateLimiter = Depends(rate_limiter),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AuthenticatedResponse:
    # Per-account guessing is already capped by the lockout (MFA failures count towards it);
    # this caps one address working through many challenges.
    issued = _limited(
        request,
        db,
        limiter,
        [(MFA_FAILURES_PER_IP, client_ip(request), None)],
        lambda exc: exc.code == "invalid_mfa",
        lambda: service.verify_mfa(body.challenge_token, body.code),
    )
    return _authenticated(response, issued)


@router.post("/refresh", response_model=AuthenticatedResponse, dependencies=SameOrigin)
def refresh(
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),  # noqa: B008
    limiter: RateLimiter = Depends(rate_limiter),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AuthenticatedResponse:
    try:
        issued = _limited(
            request,
            db,
            limiter,
            [(REFRESH_FAILURES_PER_IP, client_ip(request), None)],
            # Only a presented-and-rejected cookie counts. A signed-out browser has no cookie;
            # the interface tries a refresh on every page load, and that must never throttle an
            # office behind one address. Guessing tokens means sending one.
            lambda exc: exc.status_code == 401 and REFRESH_COOKIE in request.cookies,
            lambda: service.refresh(request.cookies.get(REFRESH_COOKIE)),
        )
        return _authenticated(response, issued)
    except ApiError as exc:
        if exc.status_code != 401:
            raise  # throttled (429): the cookie may still be good, so keep it
        # A dead refresh cookie should not linger in the browser.
        exc.headers["Set-Cookie"] = (
            f"{REFRESH_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=strict"
        )
        raise


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    response: Response,
    principal: Principal = Depends(authenticated_setup),  # noqa: B008
    service: AuthService = Depends(get_auth_service),  # noqa: B008
) -> None:
    service.logout(principal)
    _clear_refresh_cookie(response)


@router.get("/me", response_model=UserProfile)
def me(principal: Principal = Depends(authenticated_setup)) -> UserProfile:  # noqa: B008
    return user_profile(principal.user)


@router.post("/mfa/enroll", response_model=MfaEnrollmentStartResponse)
def start_mfa_enrollment(
    principal: Principal = Depends(authenticated_setup),  # noqa: B008
    service: AuthService = Depends(get_auth_service),  # noqa: B008
) -> MfaEnrollmentStartResponse:
    secret, uri = service.start_mfa_enrollment(principal)
    return MfaEnrollmentStartResponse(secret=secret, otpauth_uri=uri)


@router.post("/mfa/enroll/confirm", response_model=RecoveryCodesResponse)
def confirm_mfa_enrollment(
    body: MfaCodeRequest,
    principal: Principal = Depends(authenticated_setup),  # noqa: B008
    service: AuthService = Depends(get_auth_service),  # noqa: B008
) -> RecoveryCodesResponse:
    return RecoveryCodesResponse(
        recovery_codes=service.confirm_mfa_enrollment(principal, body.code)
    )


@router.post("/password/change", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    body: PasswordChangeRequest,
    principal: Principal = Depends(authenticated_setup),  # noqa: B008
    service: AuthService = Depends(get_auth_service),  # noqa: B008
) -> None:
    service.change_password(principal, body.current_password, body.new_password)
