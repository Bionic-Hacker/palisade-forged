"""The vulnerability management report (ADR-0015).

What a vulnerability-management lead is asked for each month, worked out from Palisade's own
records for one tenant (row-level security), over a period ``[from, to)`` in UTC days:

* **Deadline outcomes**: every finding whose deadline fell in the period. *Met*: fixed on or before
  it. *Missed*: fixed after it, or still open after it with no risk exception in force at that
  moment. *Excepted*: an exception was in force at the deadline (ADR-0014); shown, and left out of
  the on-time rate, which is met / (met + missed). *Pending*: the deadline has not come yet.
* **Time to remediate**: for findings fixed in the period, from opening to fix, mean and median,
  by deadline tier.
* **Backlog**, now: open findings, overdue (no exception in force), excepted, overdue in KEV.
* **Exceptions**: granted, ended and revoked in the period; in force now.
* **Weeks**: findings opened and fixed in each week of the period.
* **Hosts**: open, overdue and KEV findings per host, only for a role that may read assets.

Only LIVE and IMPORTED findings count: a management report never mixes in simulated or
demonstration data (ADR-0006). A finding's deadline is the one it holds now; a resolved finding
keeps the deadline it had when it was fixed (app.services.deadlines), so its outcome is stable.
A reopened finding is measured on its new clock; its earlier deadline is in its history.
"""

from __future__ import annotations

import csv
import io
import statistics
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.errors import ApiError
from app.core.provenance import Provenance
from app.core.remediation import Tier
from app.models.finding import (
    LISTED_KINDS,
    Finding,
    FindingNetwork,
    FindingStatus,
    FindingVulnerability,
)
from app.models.intel import CveIntel
from app.models.risk_exception import RiskException
from app.schemas.reports import (
    Backlog,
    DeadlineOutcomes,
    ExceptionActivity,
    HostRow,
    TierRow,
    VulnerabilityReport,
    Week,
)

COUNTED = (Provenance.LIVE, Provenance.IMPORTED)
MAX_DAYS = 366
MAX_ROWS = 200_000
BASIS = (
    "LIVE and IMPORTED findings only. Deadlines under CISA BOD 26-04 (ADR-0013); a deadline is "
    "met when the finding was fixed on or before it, missed when fixed after it or still open "
    "after it with no risk exception in force at the time (ADR-0014)."
)


@dataclass(frozen=True)
class Row:
    finding: Finding
    cve: str | None  # None for a network result without a CVE (ADR-0020)
    package: str | None  # a package vulnerability's package
    port: str | None  # where a network scan found it, e.g. 443/tcp (ADR-0017)
    kev: bool


def _start(d: date) -> datetime:
    return datetime.combine(d, time.min, tzinfo=UTC)


def default_period(today: date) -> tuple[date, date]:
    """This month so far, through today."""
    return today.replace(day=1), today + timedelta(days=1)


def check_period(period_from: date, period_to: date) -> None:
    if period_to <= period_from:
        raise ApiError(422, "period_empty", "The period must end after it starts.")
    if (period_to - period_from).days > MAX_DAYS:
        raise ApiError(422, "period_too_long", f"A report covers at most {MAX_DAYS} days.")


class ReportService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def _rows(self) -> list[Row]:
        query = (
            select(
                Finding,
                FindingVulnerability.cve,
                FindingVulnerability.package_name,
                FindingNetwork.port_label,
                CveIntel.kev,
            )
            # Outer: a network result without a CVE has no vulnerability row (ADR-0020).
            .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
            .outerjoin(FindingNetwork, FindingNetwork.finding_id == Finding.id)
            .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
            .where(
                Finding.kind.in_(LISTED_KINDS),
                Finding.provenance.in_(COUNTED),
            )
            .limit(MAX_ROWS + 1)
        )
        rows = [
            Row(f, cve, pkg, port, bool(kev)) for f, cve, pkg, port, kev in self.db.execute(query)
        ]
        if len(rows) > MAX_ROWS:
            raise ApiError(
                422, "report_too_large", f"More than {MAX_ROWS} findings: narrow the report."
            )
        return rows

    def _exceptions(self) -> dict[uuid.UUID, list[RiskException]]:
        by_finding: dict[uuid.UUID, list[RiskException]] = defaultdict(list)
        for e in self.db.scalars(select(RiskException)):
            by_finding[e.finding_id].append(e)
        return by_finding

    @staticmethod
    def _in_force(exceptions: list[RiskException], at: datetime) -> bool:
        return any(
            e.granted_at <= at < e.expires_at and (e.revoked_at is None or e.revoked_at > at)
            for e in exceptions
        )

    def outcome(self, f: Finding, exceptions: list[RiskException], now: datetime) -> str | None:
        """met, missed, excepted or pending, for a finding with a deadline; None without one."""
        due = f.due_at
        if due is None:
            return None
        fixed = f.resolved_at if f.status is FindingStatus.RESOLVED else None
        if fixed is not None and fixed <= due:
            return "met"
        if self._in_force(exceptions, due):
            return "excepted"
        if fixed is not None:
            return "missed"
        return "missed" if due < now else "pending"

    @staticmethod
    def _outcomes(counts: Counter[str]) -> DeadlineOutcomes:
        met, missed = counts["met"], counts["missed"]
        return DeadlineOutcomes(
            due=sum(counts[k] for k in ("met", "missed", "excepted", "pending")),
            met=met,
            missed=missed,
            excepted=counts["excepted"],
            pending=counts["pending"],
            on_time_rate=round(met / (met + missed), 4) if met + missed else None,
        )

    def build(self, period_from: date, period_to: date, *, with_hosts: bool) -> VulnerabilityReport:
        check_period(period_from, period_to)
        now = utcnow()
        start, end = _start(period_from), _start(period_to)
        rows = self._rows()
        exceptions = self._exceptions()

        overall: Counter[str] = Counter()
        tier_outcomes: dict[Tier, Counter[str]] = {t: Counter() for t in Tier}
        tier_days: dict[Tier, list[float]] = {t: [] for t in Tier}
        opened = remediated = 0
        week_starts = [
            period_from + timedelta(days=7 * n)
            for n in range(((period_to - period_from).days + 6) // 7)
        ]
        weeks = {w: [0, 0] for w in week_starts}

        def week_of(at: datetime) -> date:
            return week_starts[(at.date() - period_from).days // 7]

        for r in rows:
            f = r.finding
            tier = Tier(f.remediation_tier) if f.remediation_tier else None
            if f.due_at is not None and start <= f.due_at < end:
                result = self.outcome(f, exceptions.get(f.id, []), now)
                if result is not None:
                    overall[result] += 1
                    if tier is not None:
                        tier_outcomes[tier][result] += 1
            if start <= f.opened_at < end:
                opened += 1
                weeks[week_of(f.opened_at)][0] += 1
            fixed = f.resolved_at if f.status is FindingStatus.RESOLVED else None
            if fixed is not None and start <= fixed < end:
                remediated += 1
                weeks[week_of(fixed)][1] += 1
                if tier is not None:
                    tier_days[tier].append((fixed - f.opened_at).total_seconds() / 86400)

        return VulnerabilityReport(
            period_from=period_from,
            period_to=period_to,
            generated_at=now.isoformat(),
            outcomes=self._outcomes(overall),
            by_tier=[
                TierRow(
                    tier=t,
                    outcomes=self._outcomes(tier_outcomes[t]),
                    remediated=len(tier_days[t]),
                    mean_days_to_remediate=(
                        round(statistics.fmean(tier_days[t]), 1) if tier_days[t] else None
                    ),
                    median_days_to_remediate=(
                        round(statistics.median(tier_days[t]), 1) if tier_days[t] else None
                    ),
                )
                for t in Tier
            ],
            opened=opened,
            remediated=remediated,
            backlog=self._backlog(rows, exceptions, now),
            exceptions=self._exception_activity(exceptions, start, end, now),
            weeks=[Week(starts=w, opened=o, remediated=d) for w, (o, d) in weeks.items()],
            hosts=self._hosts(rows, exceptions, now) if with_hosts else None,
            basis=BASIS,
        )

    def _backlog(
        self, rows: list[Row], exceptions: dict[uuid.UUID, list[RiskException]], now: datetime
    ) -> Backlog:
        open_rows = [r for r in rows if r.finding.status is FindingStatus.OPEN]
        excepted = [r for r in open_rows if self._in_force(exceptions.get(r.finding.id, []), now)]
        excepted_ids = {r.finding.id for r in excepted}
        overdue = [
            r
            for r in open_rows
            if r.finding.due_at is not None
            and r.finding.due_at < now
            and r.finding.id not in excepted_ids
        ]
        return Backlog(
            open=len(open_rows),
            overdue=len(overdue),
            excepted=len(excepted),
            overdue_in_kev=sum(1 for r in overdue if r.kev),
            by_tier=dict(
                Counter(r.finding.remediation_tier or "not worked out" for r in open_rows)
            ),
        )

    @staticmethod
    def _exception_activity(
        exceptions: dict[uuid.UUID, list[RiskException]],
        start: datetime,
        end: datetime,
        now: datetime,
    ) -> ExceptionActivity:
        every = [e for group in exceptions.values() for e in group]
        return ExceptionActivity(
            granted=sum(1 for e in every if start <= e.granted_at < end),
            ended=sum(
                1 for e in every if e.revoked_at is None and start <= e.expires_at < min(end, now)
            ),
            revoked=sum(1 for e in every if e.revoked_at and start <= e.revoked_at < end),
            in_force_now=sum(
                1 for e in every if e.revoked_at is None and e.granted_at <= now < e.expires_at
            ),
        )

    def _hosts(
        self, rows: list[Row], exceptions: dict[uuid.UUID, list[RiskException]], now: datetime
    ) -> list[HostRow]:
        tally: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
        for r in rows:
            f = r.finding
            if f.status is not FindingStatus.OPEN:
                continue
            host = f.host_name or "unknown host"
            tally[host][0] += 1
            if (
                f.due_at is not None
                and f.due_at < now
                and not self._in_force(exceptions.get(f.id, []), now)
            ):
                tally[host][1] += 1
            tally[host][2] += int(r.kev)
        ranked = sorted(tally.items(), key=lambda kv: (-kv[1][1], -kv[1][2], -kv[1][0], kv[0]))
        return [HostRow(host=h, open=o, overdue=d, in_kev=k) for h, (o, d, k) in ranked[:25]]

    # --- the export -------------------------------------------------------------------------

    def csv(self, period_from: date, period_to: date) -> tuple[str, int]:
        """One row per finding whose deadline fell in the period, with its outcome: the evidence
        behind the report's numbers. Returns the CSV text and the number of rows."""
        check_period(period_from, period_to)
        now = utcnow()
        start, end = _start(period_from), _start(period_to)
        exceptions = self._exceptions()
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(
            [
                "cve", "package", "port", "host", "tier", "in_kev", "opened_at", "due_at",
                "resolved_at", "outcome", "exception_approved_by", "exception_expires_at",
                "deadline_basis", "deadline_policy", "finding",
            ]
        )  # fmt: skip
        count = 0
        for r in sorted(self._rows(), key=lambda r: (r.finding.due_at or now, r.cve or "")):
            f = r.finding
            if f.due_at is None or not start <= f.due_at < end:
                continue
            mine = exceptions.get(f.id, [])
            covering = next(
                (
                    e
                    for e in mine
                    if e.granted_at <= f.due_at < e.expires_at
                    and (e.revoked_at is None or e.revoked_at > f.due_at)
                ),
                None,
            )
            writer.writerow(
                [
                    safe_cell(v)
                    for v in (
                        r.cve or "",
                        r.package or "",
                        r.port or "",
                        f.host_name or "",
                        f.remediation_tier or "",
                        "yes" if r.kev else "no",
                        f.opened_at.isoformat(),
                        f.due_at.isoformat(),
                        f.resolved_at.isoformat() if f.resolved_at else "",
                        self.outcome(f, mine, now) or "",
                        covering.approved_by_label if covering else "",
                        covering.expires_at.isoformat() if covering else "",
                        f.remediation_basis or "",
                        f.remediation_policy or "",
                        f.title,
                    )
                ]
            )
            count += 1
        return out.getvalue(), count


def safe_cell(value: Any) -> str:
    """A spreadsheet must never run a cell as a formula (CSV injection): a value a tool supplied,
    such as a package or host name, that starts with = + - @ or a control character is prefixed
    with an apostrophe, which spreadsheets show as text."""
    text = str(value)
    if text and text[0] in "=+-@\t\r":
        return "'" + text
    return text
