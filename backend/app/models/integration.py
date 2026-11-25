"""Integration state and connection tests (ADR-0032).

What an integration *is* lives in code (app.integrations.catalogue); only what has been observed
lives here: the latest status and every connection test. Tests are append-only for the
application role (migration 0019).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.provenance import Provenance
from app.db.base import Base
from app.integrations.base import IntegrationStatus
from app.models._types import StrEnumType, created_at, uuid_pk
from app.models.user import User


def _in(column: str, values: list[str]) -> CheckConstraint:
    return CheckConstraint(
        f"{column} IN ({', '.join(repr(v) for v in values)})", name=f"{column}_valid"
    )


class IntegrationState(Base):
    __tablename__ = "integration_states"
    __table_args__ = (
        _in("status", [s.value for s in IntegrationStatus]),
        _in("provenance", [p.value for p in Provenance]),
    )

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[IntegrationStatus] = mapped_column(
        StrEnumType(IntegrationStatus, 16), nullable=False
    )
    provenance: Mapped[Provenance] = mapped_column(StrEnumType(Provenance, 16), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    granted_permissions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    last_tested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ConnectionTest(Base):
    __tablename__ = "integration_connection_tests"
    __table_args__ = (
        _in("status", [s.value for s in IntegrationStatus]),
        _in("provenance", [p.value for p in Provenance]),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    integration_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    tested_at: Mapped[datetime] = created_at()
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey(User.id, ondelete="SET NULL")
    )
    actor_label: Mapped[str] = mapped_column(String(254), nullable=False)
    ok: Mapped[bool] = mapped_column(nullable=False)
    status: Mapped[IntegrationStatus] = mapped_column(
        StrEnumType(IntegrationStatus, 16), nullable=False
    )
    provenance: Mapped[Provenance] = mapped_column(StrEnumType(Provenance, 16), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    missing: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
