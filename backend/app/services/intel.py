"""Refreshing public CVE intelligence, then every tenant's deadlines (ADR-0013).

One refresh:

1. **KEV**: the whole catalog (about 1,800 entries) is stored, so a finding that appears between
   refreshes is matched at once. A CVE that left the catalog is set to ``kev = false``. A catalog
   that shrank by more than a tenth since the last good read is refused, not applied: a
   truncated or substituted file must not take findings out of KEV.
2. **Vulnrichment**: CISA's SSVC decision points for the CVEs some tenant has an open finding
   for, asked once and again every few days, a bounded number per run.
3. **EPSS**: scores for the same CVEs, in batches.
4. **Deadlines**: each tenant's open findings are worked out again, in that tenant's scope.

A feed that fails is recorded (``intel_feeds.detail``) and the others still run; nothing already
stored is thrown away, and a CVE nobody has scored is taken as the riskier answer.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.clock import utcnow
from app.core.config import Settings
from app.db.tenancy import bind_tenant
from app.intel import feeds
from app.intel.feeds import FeedError, Fetch
from app.models.finding import Finding, FindingKind, FindingStatus, FindingVulnerability
from app.models.intel import CveIntel, IntelFeed
from app.models.tenant import Tenant
from app.services import deadlines

log = logging.getLogger("palisade.intel")

KEV_SHRINK_LIMIT = 0.9  # a catalog under 90% of the last good one is refused


@dataclass
class IntelRun:
    kev: str = "not due"
    vulnrichment: str = "not due"
    epss: str = "not due"
    deadlines_changed: int = 0
    failed: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"KEV: {self.kev}; Vulnrichment: {self.vulnrichment}; EPSS: {self.epss}; "
            f"{self.deadlines_changed} deadlines changed"
        )


def _feed(db: Session, name: str) -> IntelFeed:
    row = db.get(IntelFeed, name)
    if row is None:
        row = IntelFeed(feed=name)
        db.add(row)
    return row


def _due(row: IntelFeed, every: timedelta, now: datetime) -> bool:
    return row.last_success_at is None or now - row.last_success_at >= every


def _intel(db: Session, cve: str, now: datetime) -> CveIntel:
    row = db.get(CveIntel, cve)
    if row is None:
        row = CveIntel(cve=cve, kev=False, updated_at=now)
        db.add(row)
    return row


class IntelService:
    def __init__(
        self,
        factory: sessionmaker[Session],
        settings: Settings,
        *,
        get: Fetch | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.factory = factory
        self.settings = settings
        # Looked up at call time, so a test's stand-in for feeds.fetch is honoured.
        self.get: Fetch = get or (lambda url, max_bytes: feeds.fetch(url, max_bytes))
        self.clock = clock

    # --- which CVEs matter -----------------------------------------------------------------

    def _tenants(self) -> list[uuid.UUID]:
        with self.factory() as db:
            return list(db.scalars(select(Tenant.id)))

    def open_cves(self) -> set[str]:
        """Every CVE some tenant has an open finding for, read tenant by tenant (row-level
        security allows nothing else)."""
        cves: set[str] = set()
        for tenant_id in self._tenants():
            with self.factory() as db:
                bind_tenant(db, tenant_id)
                cves.update(
                    db.scalars(
                        select(FindingVulnerability.cve)
                        .join(Finding, Finding.id == FindingVulnerability.finding_id)
                        .where(
                            Finding.kind == FindingKind.PACKAGE_VULNERABILITY,
                            Finding.status == FindingStatus.OPEN,
                        )
                        .distinct()
                    )
                )
        # A CVE year beyond next year cannot be real (the smoke test's synthetic findings use
        # 2099): asking CISA and FIRST about it would only add load.
        latest = self.clock().year + 1
        return {c for c in cves if feeds.CVE.fullmatch(c) and int(c[4:8]) <= latest}

    # --- the feeds -------------------------------------------------------------------------

    def _kev(self, db: Session, now: datetime, run: IntelRun, *, force: bool) -> None:
        row = _feed(db, "kev")
        if not force and not _due(row, timedelta(hours=self.settings.intel_refresh_hours), now):
            return
        row.last_attempt_at = now
        try:
            catalog = feeds.read_kev(self.get)
            if row.records and len(catalog.entries) < row.records * KEV_SHRINK_LIMIT:
                raise FeedError(
                    f"refused: {len(catalog.entries)} entries, last good read had {row.records}"
                )
        except FeedError as exc:
            row.detail = str(exc)[:300]
            run.kev = f"failed ({row.detail})"
            run.failed.append("kev")
            return
        listed = catalog.entries
        known = {
            r.cve: r for r in db.scalars(select(CveIntel).where(CveIntel.cve.in_(sorted(listed))))
        }
        for cve, entry in listed.items():
            intel = known.get(cve)
            if intel is None:
                intel = CveIntel(cve=cve, kev=True, updated_at=now)
                db.add(intel)
            intel.kev = True
            intel.kev_date_added = entry.date_added
            intel.kev_due_date = entry.due_date
            intel.kev_ransomware = entry.ransomware
            intel.kev_forensic_triage = entry.forensic_triage
            intel.kev_name = entry.name
            intel.updated_at = now
        db.flush()
        left = db.execute(
            update(CveIntel)
            .where(CveIntel.kev.is_(True), CveIntel.cve.not_in(sorted(listed)))
            .values(
                kev=False,
                kev_date_added=None,
                kev_due_date=None,
                kev_ransomware=None,
                kev_forensic_triage=None,
                kev_name=None,
                updated_at=now,
            )
        ).rowcount  # type: ignore[attr-defined]
        row.last_success_at = now
        row.version = catalog.version
        row.records = len(listed)
        row.detail = f"read from {catalog.source}"
        run.kev = f"catalog {catalog.version}, {len(listed)} entries" + (
            f", {left} no longer listed" if left else ""
        )

    def _vulnrichment(
        self, db: Session, cves: set[str], now: datetime, run: IntelRun, *, force: bool
    ) -> None:
        row = _feed(db, "vulnrichment")
        stale = now - timedelta(days=self.settings.intel_ssvc_recheck_days)
        checked: dict[str, datetime | None] = {
            cve: at
            for cve, at in db.execute(
                select(CveIntel.cve, CveIntel.ssvc_checked_at).where(CveIntel.cve.in_(sorted(cves)))
            )
        }

        def last(cve: str) -> datetime | None:
            return checked.get(cve)

        # Never asked first, then the longest ago.
        wanted = sorted(
            (c for c in cves if force or (at := last(c)) is None or at < stale),
            key=lambda c: (last(c) is not None, last(c) or now, c),
        )[: self.settings.intel_ssvc_per_run]
        if not wanted:
            return
        row.last_attempt_at = now
        scored = asked = 0
        try:
            for cve in wanted:
                ssvc = feeds.read_ssvc(cve, self.get)
                intel = _intel(db, cve, now)
                intel.ssvc_checked_at = now
                intel.updated_at = now
                asked += 1
                if ssvc is not None:
                    intel.ssvc_exploitation = ssvc.exploitation
                    intel.ssvc_automatable = ssvc.automatable
                    intel.ssvc_technical_impact = ssvc.technical_impact
                    scored += 1
        except FeedError as exc:
            row.detail = f"stopped after {asked} of {len(wanted)}: {exc}"[:300]
            run.vulnrichment = f"failed ({row.detail})"
            run.failed.append("vulnrichment")
            return
        row.last_success_at = now
        row.records = asked
        row.detail = f"asked about {asked} CVEs; CISA has scored {scored} of them"
        run.vulnrichment = row.detail

    def _epss(
        self, db: Session, cves: set[str], now: datetime, run: IntelRun, *, force: bool
    ) -> None:
        row = _feed(db, "epss")
        if not cves or (
            not force and not _due(row, timedelta(hours=self.settings.intel_refresh_hours), now)
        ):
            return
        row.last_attempt_at = now
        try:
            scores = feeds.read_epss(cves, self.get)
        except FeedError as exc:
            row.detail = str(exc)[:300]
            run.epss = f"failed ({row.detail})"
            run.failed.append("epss")
            return
        for cve, score in scores.items():
            intel = _intel(db, cve, now)
            intel.epss, intel.epss_percentile, intel.epss_date = (
                score.score,
                score.percentile,
                score.on,
            )
            intel.updated_at = now
        dates = sorted({s.on for s in scores.values()})
        row.last_success_at = now
        row.records = len(scores)
        row.version = dates[-1].isoformat() if dates else row.version
        row.detail = f"scores for {len(scores)} of {len(cves)} CVEs"
        run.epss = row.detail

    # --- one refresh -----------------------------------------------------------------------

    def refresh(self, *, force: bool = False) -> IntelRun:
        run = IntelRun()
        now = self.clock()
        cves = self.open_cves()
        with self.factory() as db:
            self._kev(db, now, run, force=force)
            db.commit()
            self._vulnrichment(db, cves, now, run, force=force)
            db.commit()
            self._epss(db, cves, now, run, force=force)
            db.commit()
        run.deadlines_changed = self.recompute_all()
        log.info("intelligence refreshed", extra={"summary": run.summary()})
        return run

    def recompute_all(self) -> int:
        changed = 0
        for tenant_id in self._tenants():
            with self.factory() as db:
                bind_tenant(db, tenant_id)
                changed += deadlines.recompute(db)
                db.commit()
        return changed


def feed_status(db: Session) -> list[IntelFeed]:
    return list(db.scalars(select(IntelFeed).order_by(IntelFeed.feed)))
