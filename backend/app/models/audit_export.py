"""How far each tenant's audit chain has been exported to the SIEM (ADR-0011).

One row per tenant: the last record written to the export (its sequence number and hash, so the
next record's link can be checked against it), and the record at which the chain was found
broken, if it was (so the alarm is raised once, not on every run).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import SCHEMA, Base


class AuditExport(Base):
    __tablename__ = "audit_exports"
    __table_args__ = (
        CheckConstraint("last_hash ~ '^[0-9a-f]{64}$'", name="last_hash_format"),
        CheckConstraint("last_seq >= 0", name="last_seq_nonnegative"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey(f"{SCHEMA}.tenants.id", ondelete="RESTRICT"), primary_key=True
    )
    last_seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    broken_seq: Mapped[int | None] = mapped_column(BigInteger)
    exported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
