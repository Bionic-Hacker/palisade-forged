"""Rate-limit counters (spec §27, threat T-AUTH-01): fixed windows kept in PostgreSQL.

PostgreSQL rather than Redis keeps the lab at one stateful service and $0, and still gives every
API replica one shared, atomic count (INSERT ... ON CONFLICT DO UPDATE). The table holds no
personal data: a bucket is the rule name plus an HMAC of the subject (an IP address or an email),
keyed with a server secret, so the table cannot be read back into addresses or accounts.

Sign-in is limited before the tenant is known, so this table is deliberately not tenant-scoped
and has no row-level security; it is not readable through the API.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class RateLimitCounter(Base):
    __tablename__ = "rate_limit_counters"
    __table_args__ = (
        CheckConstraint("hits > 0", name="hits_positive"),
        Index("ix_rate_limit_counters_window_start", "window_start"),
    )

    bucket: Mapped[str] = mapped_column(String(96), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    hits: Mapped[int] = mapped_column(Integer, nullable=False)
