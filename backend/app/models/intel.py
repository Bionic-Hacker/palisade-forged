"""Public intelligence about CVEs, shared by every tenant (ADR-0013).

Two global tables, the only ones besides ``tenants`` and ``rate_limit_counters`` without a
tenant: what CISA and FIRST publish about a CVE is the same for everyone, and holds nothing about
any tenant. The worker fills them; no API writes them.

* ``cve_intel``: one row per CVE some tenant has a finding for, with CISA's Known Exploited
  Vulnerabilities entry, CISA Vulnrichment's SSVC decision points (the inputs to BOD 26-04), and
  FIRST's EPSS score. A value no feed has given stays NULL, and the deadline engine takes NULL as
  the riskier answer (app.core.remediation).
* ``intel_feeds``: one row per feed, with when it was last tried and last read successfully, and
  which version was read, so the interface can say how fresh the data is.

Never DELETE: a CVE CISA removes from KEV is updated to ``kev = false``.
"""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import Boolean, CheckConstraint, Date, DateTime, Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

CVE_PATTERN = r"^CVE-[0-9]{4}-[0-9]{4,19}$"


class CveIntel(Base):
    __tablename__ = "cve_intel"
    __table_args__ = (
        CheckConstraint(f"cve ~ '{CVE_PATTERN}'", name="cve_format"),
        CheckConstraint("epss IS NULL OR (epss >= 0 AND epss <= 1)", name="epss_range"),
        CheckConstraint(
            "epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)",
            name="epss_percentile_range",
        ),
        CheckConstraint(
            "ssvc_exploitation IS NULL OR ssvc_exploitation IN ('none', 'poc', 'active')",
            name="ssvc_exploitation_known",
        ),
        CheckConstraint(
            "ssvc_technical_impact IS NULL OR ssvc_technical_impact IN ('partial', 'total')",
            name="ssvc_technical_impact_known",
        ),
        CheckConstraint("kev OR kev_date_added IS NULL", name="kev_dates_only_in_kev"),
    )

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    # CISA KEV
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    kev_due_date: Mapped[date | None] = mapped_column(Date)  # CISA's own date for agencies
    kev_ransomware: Mapped[bool | None] = mapped_column(Boolean)  # "Known" campaign use
    kev_name: Mapped[str | None] = mapped_column(String(300))
    # CISA's own "forensicTriage" flag on the KEV entry (shown beside the table's answer).
    kev_forensic_triage: Mapped[bool | None] = mapped_column(Boolean)
    # CISA Vulnrichment SSVC (BOD 26-04's automatable and technical impact)
    ssvc_exploitation: Mapped[str | None] = mapped_column(String(16))
    ssvc_automatable: Mapped[bool | None] = mapped_column(Boolean)
    ssvc_technical_impact: Mapped[str | None] = mapped_column(String(16))
    # When Vulnrichment was last asked about this CVE (asked again weekly).
    ssvc_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # FIRST EPSS: the probability of exploitation in the next 30 days, and its percentile.
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    epss_date: Mapped[date | None] = mapped_column(Date)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class IntelFeed(Base):
    __tablename__ = "intel_feeds"
    __table_args__ = (
        CheckConstraint("feed IN ('kev', 'epss', 'vulnrichment')", name="feed_known"),
    )

    feed: Mapped[str] = mapped_column(String(16), primary_key=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # What was read: KEV's catalogVersion, EPSS's score date.
    version: Mapped[str | None] = mapped_column(String(64))
    records: Mapped[int | None] = mapped_column(Integer)
    # Where it came from, or why the last attempt failed.
    detail: Mapped[str | None] = mapped_column(String(300))
