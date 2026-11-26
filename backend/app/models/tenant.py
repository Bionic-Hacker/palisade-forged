"""Tenants: a business unit or a client, the unit of data isolation (ADR-0003).

Every tenant-scoped table carries ``tenant_id`` and a PostgreSQL row-level security policy that
admits only rows of the tenant bound to the current transaction (``palisade.tenant_id``). With no
tenant bound, every policy evaluates to false: queries fail closed and return nothing.
tests/integration/test_tenant_isolation.py proves every table with a ``tenant_id`` has the policy.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, String
from sqlalchemy.orm import Mapped, MappedColumn, mapped_column

from app.db.base import SCHEMA, Base
from app.models._types import created_at, uuid_pk

# Fixed identities seeded by migration 0002.
# The platform tenant holds events that belong to no customer tenant yet, such as a sign-in
# attempt for an unknown email address. The lab tenant is the default tenant of a local install.
PLATFORM_TENANT_ID = uuid.UUID("00000000-0000-4000-8000-000000000001")
LAB_TENANT_ID = uuid.UUID("00000000-0000-4000-8000-000000000002")


class Tenant(Base):
    __tablename__ = "tenants"
    __table_args__ = (CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'", name="slug_format"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    slug: Mapped[str] = mapped_column(String(63), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    is_platform: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = created_at()


def tenant_fk() -> MappedColumn[uuid.UUID]:
    """The tenant column every tenant-scoped table carries."""
    return mapped_column(
        ForeignKey(f"{SCHEMA}.tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
