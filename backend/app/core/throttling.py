"""Applying rate limits in request handling, and auditing refusals (ADR-0005)."""

from __future__ import annotations

import uuid

from fastapi import Request
from sqlalchemy.orm import Session

from app.models.audit import AuditResult
from app.models.user import User
from app.security.rate_limit import Count, RateLimiter, RateRule
from app.services import audit
from app.services.audit import AuditAction, RequestContext


def rate_limiter(request: Request) -> RateLimiter:
    limiter: RateLimiter = request.app.state.rate_limiter
    return limiter


def client_ip(request: Request) -> str:
    # Already resolved by ClientIpMiddleware (trusted proxies only); never X-Forwarded-For here.
    return request.client.host if request.client else "unknown"


def audit_refusal(
    db: Session,
    ctx: RequestContext,
    rule: RateRule,
    count: Count,
    *,
    actor: User | str | None,
    tenant_id: uuid.UUID | None = None,
) -> None:
    """One audit record per window, when the limit is first reached (see RateLimiter)."""
    audit.record(
        db,
        action=AuditAction.RATE_LIMITED,
        result=AuditResult.DENIED,
        actor=actor,
        ctx=ctx,
        resource_type="rate_limit",
        resource_id=rule.name,
        details={
            "limit": count.limit,
            "window_seconds": rule.window_seconds,
            "counts": rule.counts,
        },
        tenant_id=tenant_id,
    )
    db.commit()
