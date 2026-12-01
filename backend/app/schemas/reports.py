"""Vulnerability management report shapes (ADR-0015)."""

from __future__ import annotations

from datetime import date

from pydantic import BaseModel

from app.core.remediation import Tier


class DeadlineOutcomes(BaseModel):
    """Every deadline that fell in the period, and what became of it."""

    due: int  # deadlines in the period
    met: int  # fixed on or before the deadline
    missed: int  # fixed late, or still open after it with no exception in force then
    excepted: int  # an exception was in force at the deadline
    pending: int  # the deadline is still ahead (the period runs to a future date)
    on_time_rate: float | None  # met / (met + missed); None with nothing to measure


class TierRow(BaseModel):
    tier: Tier
    outcomes: DeadlineOutcomes
    remediated: int  # fixed in the period
    mean_days_to_remediate: float | None
    median_days_to_remediate: float | None


class Backlog(BaseModel):
    """Open now, whatever the period."""

    open: int
    overdue: int  # past the deadline, no exception in force
    excepted: int
    overdue_in_kev: int
    by_tier: dict[str, int]


class ExceptionActivity(BaseModel):
    granted: int
    ended: int  # expired in the period
    revoked: int
    in_force_now: int


class Week(BaseModel):
    starts: date
    opened: int
    remediated: int


class HostRow(BaseModel):
    host: str
    open: int
    overdue: int
    in_kev: int


class VulnerabilityReport(BaseModel):
    period_from: date
    period_to: date  # exclusive
    generated_at: str
    outcomes: DeadlineOutcomes
    by_tier: list[TierRow]
    opened: int
    remediated: int
    backlog: Backlog
    exceptions: ExceptionActivity
    weeks: list[Week]
    # None for a role that may not read the asset inventory (an executive sees the aggregate).
    hosts: list[HostRow] | None
    basis: str  # what the numbers are drawn from, in words
