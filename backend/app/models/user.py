"""Users and the six Palisade Forged roles (Phase 0, authorization model)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Integer,
    LargeBinary,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.clock import utcnow
from app.db.base import Base
from app.models._types import StrEnumType, created_at, timestamp, uuid_pk
from app.models.tenant import tenant_fk


class Role(StrEnum):
    ADMINISTRATOR = "ADMINISTRATOR"
    SECURITY_ENGINEER = "SECURITY_ENGINEER"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    VULNERABILITY_MANAGER = "VULNERABILITY_MANAGER"
    AUDITOR = "AUDITOR"
    EXECUTIVE = "EXECUTIVE"  # read-only executive


# Phase 0: TOTP MFA is required for every role. A session without it may only finish setup.
ROLES_REQUIRING_MFA = frozenset(Role)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN (" + ", ".join(f"'{r.value}'" for r in Role) + ")", name="role_valid"
        ),
        CheckConstraint("email = lower(email)", name="email_lowercase"),
        CheckConstraint("failed_login_count >= 0", name="failed_count_nonnegative"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    # Unique across tenants: sign-in identifies the tenant from the email address alone
    # (palisade.login_lookup), so one address can belong to only one tenant.
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    role: Mapped[Role] = mapped_column(StrEnumType(Role, 32), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Set while the password is a temporary one an administrator issued (ADR-0028): after this
    # time it no longer signs in. Cleared when the user sets their own.
    temporary_password_expires_at: Mapped[datetime | None] = timestamp()
    # TOTP secrets are encrypted at rest with a key the database never sees (Fernet tokens).
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_secret: Mapped[bytes | None] = mapped_column(LargeBinary)
    mfa_pending_secret: Mapped[bytes | None] = mapped_column(LargeBinary)
    # Highest TOTP time-step accepted so far: a code can never be replayed.
    mfa_last_used_step: Mapped[int | None] = mapped_column(BigInteger)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = timestamp()
    password_changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_login_at: Mapped[datetime | None] = timestamp()
    # A display preference only: never consulted for any access decision.
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )
