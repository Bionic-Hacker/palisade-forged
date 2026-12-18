"""Findings (ADR-0012): applying a tool's vulnerability snapshot, and reading the result.

Findings of every kind live in one table (``findings``); a package vulnerability keeps its CVE
and package in ``finding_vulnerability`` beside it. The Vulnerabilities page and API are a view
on findings of kind ``package_vulnerability``.

Writing happens only through an integration's sync, which hands this module a snapshot of what
the tool currently reports. A snapshot is applied in one transaction:

  * a finding not seen before opens (an ``opened`` event);
  * a finding seen again has what the tool observes refreshed; a resolved one reopens
    (``reopened``);
  * only when the snapshot is complete, an open finding the tool no longer reports resolves
    (``resolved``). An incomplete read (a failed shard, a timeout, a cap, a missing index)
    resolves nothing, so a dropped connection can never mark a host's findings as fixed.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.errors import ApiError
from app.core.provenance import Provenance
from app.core.remediation import Policy, Tier
from app.integrations.wazuh_indexer import VulnerabilitySnapshot, WazuhVulnerability
from app.models.detection import Severity
from app.models.finding import (
    LISTED_KINDS,
    NETWORK_KINDS,
    Finding,
    FindingEvent,
    FindingEventKind,
    FindingKind,
    FindingNetwork,
    FindingStatus,
    FindingVulnerability,
)
from app.models.integration import Integration
from app.models.intel import CveIntel
from app.models.risk_exception import RiskException
from app.schemas.vulnerabilities import (
    AssetVulnerabilityCounts,
    NetworkOut,
    OpenCounts,
    PackageGroup,
    PackageGroupList,
    VulnerabilityDetail,
    VulnerabilityEventOut,
    VulnerabilityList,
    VulnerabilityOut,
)
from app.services.assets import escape_like
from app.services.exceptions import active_by_finding, active_condition, summary

RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
GROUP_ROW_LIMIT = 100_000  # open findings grouped in one request (lab and mid scale)


# --- applying a snapshot ------------------------------------------------------------------


@dataclass
class VulnerabilityTally:
    run: uuid.UUID
    complete: bool
    reason: str | None
    total: int = 0
    opened: int = 0
    reopened: int = 0
    resolved: int = 0
    open_now: int = 0
    opened_by_severity: dict[str, int] = field(default_factory=dict)

    @property
    def changed(self) -> bool:
        return bool(self.opened or self.reopened or self.resolved)

    def detail(self) -> str:
        text = (
            f"{self.total} vulnerabilities: {self.opened} new, {self.reopened} reopened, "
            f"{self.resolved} resolved, {self.open_now} open"
        )
        if not self.complete:
            text += f" (incomplete read, nothing resolved: {self.reason})"
        elif self.reason:
            text += f" ({self.reason})"
        return text


def _finding_observed(f: WazuhVulnerability) -> dict[str, Any]:
    return {
        "title": f.title or f"{f.cve} in {f.package_name}",
        "severity": Severity(f.severity) if f.severity else None,
        "score": f.score,
        "host_name": f.agent_name,
        "tool_detected_at": f.detected_at,
    }


def _details_observed(f: WazuhVulnerability) -> dict[str, Any]:
    return {
        "score_version": f.score_version,
        "under_evaluation": f.under_evaluation,
        "category": f.category,
        "condition": f.condition,
        "fixed_version": f.fixed_version,
        "reference": f.reference,
        "published_at": f.published_at,
    }


def apply_snapshot(
    db: Session,
    integration: Integration,
    snapshot: VulnerabilitySnapshot,
    provenance: Provenance,
    source: uuid.UUID | None,
    assets_by_agent: dict[str, uuid.UUID],
) -> VulnerabilityTally:
    """Apply a vulnerability snapshot to the integration's findings. The caller holds the
    integration's row lock (concurrent syncs serialise) and commits."""
    now = utcnow()
    tally = VulnerabilityTally(run=uuid.uuid4(), complete=snapshot.complete, reason=snapshot.reason)
    existing = {
        f.source_ref: (f, d)
        for f, d in db.execute(
            select(Finding, FindingVulnerability)
            .join(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
            .where(
                Finding.integration_id == integration.id,
                Finding.kind == FindingKind.PACKAGE_VULNERABILITY,
            )
        ).all()
    }

    def event(finding_id: uuid.UUID, kind: FindingEventKind) -> None:
        db.add(
            FindingEvent(
                id=uuid.uuid4(),
                tenant_id=integration.tenant_id,
                finding_id=finding_id,
                kind=kind,
                at=now,
                sync_run=tally.run,
            )
        )

    handled: set[str] = set()
    for item in snapshot.findings:
        if item.finding_id in handled:
            continue  # the same document twice in one read: once is enough
        handled.add(item.finding_id)
        tally.total += 1
        observed = _finding_observed(item)
        details = _details_observed(item)
        asset_id = assets_by_agent.get(item.agent_id or "")
        pair = existing.get(item.finding_id)
        if pair is None:
            finding_id = uuid.uuid4()
            db.add(
                Finding(
                    id=finding_id,
                    tenant_id=integration.tenant_id,
                    integration_id=integration.id,
                    kind=FindingKind.PACKAGE_VULNERABILITY,
                    agent_id=item.agent_id,
                    asset_id=asset_id,
                    status=FindingStatus.OPEN,
                    first_seen_at=now,
                    opened_at=now,
                    last_seen_at=now,
                    last_sync_run=tally.run,
                    provenance=provenance,
                    source_integration_id=source,
                    source_ref=item.finding_id,
                    observed_at=now,
                    **observed,
                )
            )
            db.flush()  # the details' foreign key needs the finding first
            db.add(
                FindingVulnerability(
                    finding_id=finding_id,
                    tenant_id=integration.tenant_id,
                    cve=item.cve,
                    package_name=item.package_name,
                    package_version=item.package_version,
                    package_arch=item.package_arch,
                    package_path=item.package_path,
                    **details,
                )
            )
            event(finding_id, FindingEventKind.OPENED)
            tally.opened += 1
            key = item.severity or "unscored"
            tally.opened_by_severity[key] = tally.opened_by_severity.get(key, 0) + 1
            continue
        finding, vuln = pair
        for name, value in observed.items():
            if getattr(finding, name) != value:
                setattr(finding, name, value)
        for name, value in details.items():
            if getattr(vuln, name) != value:
                setattr(vuln, name, value)
        if asset_id is not None and finding.asset_id != asset_id:
            finding.asset_id = asset_id
        finding.last_seen_at = now
        finding.observed_at = now
        finding.last_sync_run = tally.run
        if finding.status is FindingStatus.RESOLVED:
            finding.status = FindingStatus.OPEN
            finding.resolved_at = None
            finding.opened_at = now
            event(finding.id, FindingEventKind.REOPENED)
            tally.reopened += 1

    if snapshot.complete:
        for ref, (finding, _) in existing.items():
            if finding.status is FindingStatus.OPEN and ref not in snapshot.seen:
                finding.status = FindingStatus.RESOLVED
                finding.resolved_at = now
                event(finding.id, FindingEventKind.RESOLVED)
                tally.resolved += 1
    db.flush()
    tally.open_now = (
        db.scalar(
            select(func.count()).where(
                Finding.integration_id == integration.id,
                Finding.kind == FindingKind.PACKAGE_VULNERABILITY,
                Finding.status == FindingStatus.OPEN,
            )
        )
        or 0
    )
    return tally


# --- reading: the Vulnerabilities view ----------------------------------------------------


def to_out(
    f: Finding,
    v: FindingVulnerability | None,  # None: a network result without a CVE (ADR-0020)
    integration: Integration,
    intel: CveIntel | None,
    exception: RiskException | None = None,
    network: FindingNetwork | None = None,
) -> VulnerabilityOut:
    return VulnerabilityOut(
        id=f.id,
        kind=f.kind,
        cve=v.cve if v is not None else None,
        severity=f.severity,
        score=f.score,
        score_version=v.score_version if v is not None else None,
        under_evaluation=v.under_evaluation if v is not None else f.score is None,
        category=v.category if v is not None else "Network",
        package_name=v.package_name if v is not None else None,
        package_version=v.package_version if v is not None else None,
        package_arch=v.package_arch if v is not None else None,
        package_path=v.package_path if v is not None else None,
        condition=v.condition if v is not None else None,
        fixed_version=v.fixed_version if v is not None else None,
        title=f.title,
        reference=v.reference if v is not None else None,
        published_at=v.published_at if v is not None else None,
        tool_detected_at=f.tool_detected_at,
        agent_id=f.agent_id,
        host_name=f.host_name,
        asset_id=f.asset_id,
        status=f.status,
        first_seen_at=f.first_seen_at,
        opened_at=f.opened_at,
        last_seen_at=f.last_seen_at,
        resolved_at=f.resolved_at,
        provenance=f.provenance,
        integration_id=f.integration_id,
        integration_name=integration.name,
        source_ref=f.source_ref or "",
        remediation_tier=Tier(f.remediation_tier) if f.remediation_tier else None,
        due_at=f.due_at,
        forensic_triage=f.forensic_triage,
        remediation_basis=f.remediation_basis,
        remediation_policy=Policy(f.remediation_policy) if f.remediation_policy else None,
        kev=bool(intel is not None and intel.kev),
        kev_date_added=intel.kev_date_added if intel is not None else None,
        kev_ransomware=intel.kev_ransomware if intel is not None else None,
        kev_forensic_triage=intel.kev_forensic_triage if intel is not None else None,
        epss=intel.epss if intel is not None else None,
        epss_percentile=intel.epss_percentile if intel is not None else None,
        exception=summary(exception, utcnow()) if exception is not None else None,
        network=NetworkOut(
            host_ip=network.host_ip,
            port=network.port,
            protocol=network.protocol,
            port_label=network.port_label,
            nvt_oid=network.nvt_oid,
            nvt_name=network.nvt_name,
            qod=network.qod,
            solution_type=network.solution_type,
            solution=network.solution,
        )
        if network is not None
        else None,
    )


def excepted_now() -> Any:
    """SQL: the finding has a risk exception in force now (ADR-0014)."""
    return (
        select(RiskException.id)
        .where(RiskException.finding_id == Finding.id, active_condition(utcnow()))
        .exists()
    )


_severity_rank = case(
    (Finding.severity == "critical", 4),
    (Finding.severity == "high", 3),
    (Finding.severity == "medium", 2),
    (Finding.severity == "low", 1),
    else_=0,
)

_reopened = (
    select(FindingEvent.id)
    .where(
        FindingEvent.finding_id == Finding.id,
        FindingEvent.kind == FindingEventKind.REOPENED,
    )
    .exists()
)


def _vulnerabilities() -> Any:
    return (
        select(Finding, FindingVulnerability, Integration, CveIntel, FindingNetwork)
        # Outer: a network result without a CVE has no vulnerability details (ADR-0020).
        .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
        .join(Integration, Integration.id == Finding.integration_id)
        .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
        .outerjoin(FindingNetwork, FindingNetwork.finding_id == Finding.id)
        .where(Finding.kind.in_(LISTED_KINDS))
    )


@dataclass(frozen=True)
class Filters:
    q: str | None = None
    severity: list[Severity] | None = None
    status: str = "open"  # open, resolved, reopened (open after being resolved) or all
    asset_id: uuid.UUID | None = None
    provenance: Provenance | None = None
    opened_within_hours: int | None = None
    cve: str | None = None
    package: str | None = None
    kind: FindingKind | None = None  # package, network, or network without a CVE (ADR-0020)
    nvt: str | None = None  # a Greenbone test: every query filtered here outer-joins it
    tier: list[Tier] | None = None
    overdue: bool = False  # open, past its deadline, and no risk exception in force
    kev: bool | None = None
    excepted: bool | None = None  # a risk exception in force

    def apply(self, query: Any) -> Any:
        if self.q:
            pattern = f"%{escape_like(self.q.strip())}%"
            query = query.where(
                or_(
                    FindingVulnerability.cve.ilike(pattern, escape="\\"),
                    FindingVulnerability.package_name.ilike(pattern, escape="\\"),
                    Finding.host_name.ilike(pattern, escape="\\"),
                    Finding.title.ilike(pattern, escape="\\"),
                )
            )
        if self.severity:
            query = query.where(Finding.severity.in_(self.severity))
        if self.status == "reopened":
            query = query.where(Finding.status == FindingStatus.OPEN, _reopened)
        elif self.status != "all":
            query = query.where(Finding.status == FindingStatus(self.status))
        if self.asset_id:
            query = query.where(Finding.asset_id == self.asset_id)
        if self.provenance:
            query = query.where(Finding.provenance == self.provenance)
        if self.opened_within_hours:
            since = utcnow() - timedelta(hours=self.opened_within_hours)
            query = query.where(Finding.opened_at >= since)
        if self.cve:
            query = query.where(FindingVulnerability.cve == self.cve.strip().upper())
        if self.package:
            query = query.where(FindingVulnerability.package_name == self.package)
        if self.kind:
            query = query.where(Finding.kind == self.kind)
        if self.nvt:
            query = query.where(FindingNetwork.nvt_oid == self.nvt)
        if self.tier:
            query = query.where(Finding.remediation_tier.in_([t.value for t in self.tier]))
        if self.overdue:
            query = query.where(
                Finding.status == FindingStatus.OPEN, Finding.due_at < utcnow(), ~excepted_now()
            )
        if self.excepted is not None:
            query = query.where(excepted_now() if self.excepted else ~excepted_now())
        if self.kev is not None:  # every query filtered here outer-joins cve_intel
            query = query.where(CveIntel.kev.is_(True) if self.kev else CveIntel.kev.is_not(True))
        return query


class VulnerabilityService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def _open_counts(self) -> OpenCounts:
        rows = self.db.execute(
            select(Finding.severity, func.count())
            .where(
                Finding.kind.in_(LISTED_KINDS),
                Finding.status == FindingStatus.OPEN,
            )
            .group_by(Finding.severity)
        ).all()
        counts = {s.value: 0 for s in Severity} | {"unscored": 0}
        for severity, n in rows:
            counts[Severity(severity).value if severity else "unscored"] = n
        week = (
            self.db.scalar(
                select(func.count()).where(
                    Finding.kind.in_(LISTED_KINDS),
                    Finding.status == FindingStatus.OPEN,
                    Finding.opened_at >= utcnow() - timedelta(days=7),
                )
            )
            or 0
        )
        now = utcnow()

        def count_open(*where: Any) -> int:
            return (
                self.db.scalar(
                    select(func.count())
                    .select_from(Finding)
                    .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
                    .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
                    .where(
                        Finding.kind.in_(LISTED_KINDS),
                        Finding.status == FindingStatus.OPEN,
                        *where,
                    )
                )
                or 0
            )

        return OpenCounts(
            **counts,
            opened_last_7_days=week,
            overdue=count_open(Finding.due_at < now, ~excepted_now()),
            excepted=count_open(excepted_now()),
            due_within_7_days=count_open(
                Finding.due_at >= now, Finding.due_at < now + timedelta(days=7)
            ),
            forensic_triage=count_open(Finding.forensic_triage.is_(True)),
            in_kev=count_open(CveIntel.kev.is_(True)),
        )

    def list(self, filters: Filters, *, limit: int = 200, offset: int = 0) -> VulnerabilityList:
        query = filters.apply(_vulnerabilities())
        total = self.db.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = self.db.execute(
            # Soonest deadline first (no deadline last), then the likeliest to be exploited.
            query.order_by(
                Finding.due_at.asc().nulls_last(),
                CveIntel.epss.desc().nulls_last(),
                _severity_rank.desc(),
                Finding.score.desc().nulls_last(),
                FindingVulnerability.cve.desc(),
                Finding.host_name,
                Finding.id,
            )
            .limit(limit)
            .offset(offset)
        ).all()
        exceptions = active_by_finding(self.db, [f.id for f, _, _, _, _ in rows])
        return VulnerabilityList(
            items=[to_out(f, v, i, c, exceptions.get(f.id), n) for f, v, i, c, n in rows],
            total=total,
            open=self._open_counts(),
        )

    def by_package(
        self, filters: Filters, *, limit: int = 200, offset: int = 0
    ) -> PackageGroupList:
        """Group matching findings into remediations: one per package and condition, and one
        per Greenbone test for network vulnerabilities (its fix applies wherever it was found)."""
        rows = self.db.execute(
            filters.apply(
                select(
                    Finding.kind,
                    FindingVulnerability.package_name,
                    FindingVulnerability.condition,
                    FindingVulnerability.fixed_version,
                    FindingVulnerability.package_version,
                    FindingNetwork.nvt_oid,
                    FindingNetwork.nvt_name,
                    FindingNetwork.solution,
                    FindingNetwork.port_label,
                    FindingVulnerability.cve,
                    Finding.severity,
                    Finding.score,
                    Finding.host_name,
                    Finding.agent_id,
                    Finding.due_at,
                    Finding.remediation_tier,
                    Finding.forensic_triage,
                    CveIntel.kev,
                )
                .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
                .outerjoin(FindingNetwork, FindingNetwork.finding_id == Finding.id)
                .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
                .where(Finding.kind.in_(LISTED_KINDS))
            ).limit(GROUP_ROW_LIMIT)
        ).all()
        groups: dict[tuple[str, str, str | None], dict[str, Any]] = {}
        for (
            kind,
            package,
            condition,
            fixed,
            version,
            oid,
            nvt_name,
            solution,
            port,
            cve,
            severity,
            score,
            host,
            agent,
            due,
            tier,
            triage,
            kev,
        ) in rows:
            network = FindingKind(kind) in NETWORK_KINDS
            key = ("network", oid or "", None) if network else ("package", package or "", condition)
            g = groups.setdefault(
                key,
                {
                    "kind": FindingKind(kind),
                    "name": (nvt_name or oid or "network test") if network else package or "",
                    "oid": oid if network else None,
                    "condition": (solution[:200] if solution else None) if network else condition,
                    "fixed": None if network else fixed,
                    "versions": set(),
                    "cves": {},
                    "hosts": set(),
                    "findings": 0,
                    "rank": 0,
                    "score": None,
                    "due": None,
                    "tier": None,
                    "kev": False,
                    "triage": 0,
                },
            )
            g["findings"] += 1
            if due is not None and (g["due"] is None or due < g["due"]):
                g["due"] = due
            if tier and (g["tier"] is None or Tier(tier).rank < g["tier"].rank):
                g["tier"] = Tier(tier)
            g["kev"] = g["kev"] or bool(kev)
            g["triage"] += int(bool(triage))
            shown = port if network else version
            if shown:
                g["versions"].add(shown)
            g["hosts"].add(host or agent or "unknown host")
            rank = RANK.get(severity or "", 0)
            if cve:  # a result without a CVE adds none (ADR-0020)
                g["cves"][cve] = max(g["cves"].get(cve, (0, -1.0)), (rank, score or -1.0))
            g["rank"] = max(g["rank"], rank)
            if score is not None and (g["score"] is None or score > g["score"]):
                g["score"] = score
        names = {v: k for k, v in RANK.items()}
        items = [
            PackageGroup(
                kind=g["kind"],
                package_name=g["name"],
                nvt_oid=g["oid"],
                condition=g["condition"],
                fixed_version=g["fixed"],
                versions=sorted(g["versions"])[:20],
                cves=[c for c, _ in sorted(g["cves"].items(), key=lambda kv: kv[1], reverse=True)][
                    :20
                ],
                cve_count=len(g["cves"]),
                hosts=sorted(g["hosts"])[:20],
                host_count=len(g["hosts"]),
                finding_count=g["findings"],
                worst_severity=Severity(names[g["rank"]]) if g["rank"] else None,
                max_score=g["score"],
                earliest_due_at=g["due"],
                most_urgent_tier=g["tier"],
                kev=g["kev"],
                forensic_triage=g["triage"],
            )
            for g in groups.values()
        ]
        # The most urgent remediation first: soonest deadline, then most urgent tier, then the
        # widest and most severe.
        far = datetime.max.replace(tzinfo=UTC)
        items.sort(
            key=lambda p: (
                p.earliest_due_at or far,
                p.most_urgent_tier.rank if p.most_urgent_tier else len(Tier),
                -p.host_count,
                -RANK.get(p.worst_severity.value if p.worst_severity else "", 0),
                -(p.max_score or 0),
            )
        )
        return PackageGroupList(items=items[offset : offset + limit], total=len(items))

    def get(self, finding_id: uuid.UUID) -> VulnerabilityDetail:
        row = self.db.execute(_vulnerabilities().where(Finding.id == finding_id)).first()
        if row is None:
            raise ApiError(404, "not_found", "Vulnerability not found")
        events: Iterable[FindingEvent] = self.db.scalars(
            select(FindingEvent)
            .where(FindingEvent.finding_id == finding_id)
            .order_by(FindingEvent.at, FindingEvent.id)
        )
        return VulnerabilityDetail(
            **to_out(
                row[0],
                row[1],
                row[2],
                row[3],
                active_by_finding(self.db, [row[0].id]).get(row[0].id),
                row[4],
            ).model_dump(),
            events=[VulnerabilityEventOut(kind=e.kind, at=e.at) for e in events],
        )

    def open_counts_by_asset(
        self, asset_ids: Sequence[uuid.UUID]
    ) -> dict[uuid.UUID, AssetVulnerabilityCounts]:
        if not asset_ids:
            return {}
        rows = self.db.execute(
            select(Finding.asset_id, Finding.severity, func.count())
            .where(
                Finding.kind.in_(LISTED_KINDS),
                Finding.asset_id.in_(asset_ids),
                Finding.status == FindingStatus.OPEN,
            )
            .group_by(Finding.asset_id, Finding.severity)
        ).all()
        found: dict[uuid.UUID, dict[str, int]] = {}
        for asset_id, severity, n in rows:
            if asset_id is None:
                continue
            counts = found.setdefault(asset_id, {})
            key = Severity(severity).value if severity else "unscored"
            counts[key] = counts.get(key, 0) + n
        return {a: AssetVulnerabilityCounts(**c, total=sum(c.values())) for a, c in found.items()}
