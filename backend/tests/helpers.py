"""Test helpers: create users and tenants directly, sign in through the real API, read the audit
log. Helpers use the application database role, so row-level security applies to them exactly as
it does to the API: each one binds the tenant it works in (the lab tenant unless told otherwise).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any

import pyotp
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.db.tenancy import bind_tenant
from app.models.audit import AuditLog
from app.models.session import AuthSession
from app.models.tenant import LAB_TENANT_ID, PLATFORM_TENANT_ID
from app.models.user import Role, User
from app.security.mfa import MfaService
from app.security.passwords import PasswordHasher

DEFAULT_PASSWORD = "correct horse battery staple 42"


@contextmanager
def tenant_db(app: FastAPI, tenant_id: uuid.UUID = LAB_TENANT_ID) -> Iterator[Session]:
    """An app-role session bound to one tenant. Without the binding, row-level security hides
    every row: that is the point, and tests/integration/test_tenant_isolation.py proves it."""
    with app.state.session_factory() as db:
        bind_tenant(db, tenant_id)
        yield db


def create_tenant(migrator_engine: Engine, slug: str, name: str | None = None) -> uuid.UUID:
    """Tenants are created by operators (the app role may only read them), so tests create them
    as the schema owner."""
    tenant_id = uuid.uuid4()
    with migrator_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO palisade.tenants (id, slug, name, is_platform, created_at) "
                "VALUES (:id, :slug, :name, false, now())"
            ),
            {"id": tenant_id, "slug": slug, "name": name or slug.title()},
        )
    return tenant_id


def create_user(
    app: FastAPI,
    email: str = "analyst@example.com",
    *,
    password: str = DEFAULT_PASSWORD,
    role: Role = Role.SECURITY_ANALYST,
    tenant_id: uuid.UUID = LAB_TENANT_ID,
    **fields: Any,
) -> User:
    hasher: PasswordHasher = app.state.hasher
    with app.state.session_factory() as db:
        bind_tenant(db, tenant_id)
        user = User(
            tenant_id=tenant_id,
            email=email,
            display_name=email.split("@")[0].title(),
            role=role,
            password_hash=hasher.hash(password),
            **fields,
        )
        db.add(user)
        db.commit()
        return user


def create_mfa_user(
    app: FastAPI, email: str, *, role: Role = Role.SECURITY_ANALYST, **fields: Any
) -> tuple[User, str]:
    """A user with MFA already enrolled (every role requires MFA). Returns (user, TOTP secret)."""
    secret = pyotp.random_base32()
    mfa: MfaService = app.state.mfa
    user = create_user(
        app, email, role=role, mfa_enabled=True, mfa_secret=mfa.encrypt(secret), **fields
    )
    return user, secret


def login(client: TestClient, email: str, password: str = DEFAULT_PASSWORD) -> Any:
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def access_token(client: TestClient, email: str, password: str = DEFAULT_PASSWORD) -> str:
    response = login(client, email, password)
    assert response.status_code == 200, response.text
    token: str = response.json()["access_token"]
    return token


def mfa_login(client: TestClient, email: str, secret: str, password: str = DEFAULT_PASSWORD) -> str:
    """Sign in with password then TOTP through the real API; returns the access token."""
    first = login(client, email, password)
    assert first.status_code == 200, first.text
    challenge = first.json()["challenge_token"]
    second = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge, "code": pyotp.TOTP(secret).now()},
    )
    assert second.status_code == 200, second.text
    token: str = second.json()["access_token"]
    return token


def enroll_mfa(client: TestClient, token: str) -> tuple[str, list[str]]:
    """Enroll TOTP through the API; returns (secret, recovery codes)."""
    start = client.post("/api/v1/auth/mfa/enroll", headers=bearer(token))
    assert start.status_code == 200, start.text
    secret: str = start.json()["secret"]
    confirm = client.post(
        "/api/v1/auth/mfa/enroll/confirm",
        headers=bearer(token),
        json={"code": pyotp.TOTP(secret).now()},
    )
    assert confirm.status_code == 200, confirm.text
    return secret, confirm.json()["recovery_codes"]


def audit_entries(
    app: FastAPI, action: str | None = None, tenant_id: uuid.UUID | None = None
) -> list[AuditLog]:
    """Audit records of one tenant, or by default of the lab and platform tenants (where events
    before any tenant is known, such as an unknown email, are recorded), in sequence order."""
    tenants = [tenant_id] if tenant_id else [LAB_TENANT_ID, PLATFORM_TENANT_ID]
    entries: list[AuditLog] = []
    with app.state.session_factory() as db:
        for tenant in tenants:
            bind_tenant(db, tenant)
            query = select(AuditLog).where(AuditLog.tenant_id == tenant)
            if action is not None:
                query = query.where(AuditLog.action == action)
            entries.extend(db.scalars(query).all())
            db.commit()
    return sorted(entries, key=lambda e: e.seq)


def get_user(app: FastAPI, email: str, tenant_id: uuid.UUID = LAB_TENANT_ID) -> User:
    with app.state.session_factory() as db:
        bind_tenant(db, tenant_id)
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        return user


def session_token(app: FastAPI, user: User, *, mfa_verified: bool = True) -> str:
    """Issue a real access token for `user` without going through login (for wide sweeps).

    Uses the same TokenService and session model as login, so the token is validated exactly
    like a real one on every request.
    """
    with app.state.session_factory() as db:
        bind_tenant(db, user.tenant_id)
        session = AuthSession(
            tenant_id=user.tenant_id,
            user_id=user.id,
            expires_at=utcnow() + timedelta(hours=1),
            mfa_verified=mfa_verified,
        )
        db.add(session)
        db.commit()
        token: str = app.state.tokens.issue_access(user.id, user.tenant_id, session.id)
        return token
