"""Network vulnerability findings from Greenbone (ADR-0017): applying a scan snapshot.

A network finding is one CVE that a scan found on one host and port, as one Greenbone test
reports it. It lives in ``findings`` beside the package findings (kind ``network_vulnerability``),
keeps its CVE in ``finding_vulnerability`` like every vulnerability finding, so deadlines,
exceptions and reports treat it the same way, and keeps where it was found in
``finding_network``.

Applying a snapshot follows app/services/findings.py (opened, refreshed, reopened, each with a
history event), with one difference in what counts as proof of a fix. Wazuh's inventory covers
every host it has an agent on, so a finding missing from a complete read is fixed. A scan covers
only the hosts its task targets, so a network finding resolves only when **its host was scanned**
in one of the reports read, the read was complete, and the finding was not reported again. A
host that drops out of every scan keeps its findings open, with the date they were last seen:
not being looked at is not the same as being fixed.

A result that names no CVE (a weak cipher, a default login, an exposed management page) is a
finding of kind ``network_weakness`` (ADR-0020): one per host, port and test, with the same
``finding_network`` details and the same rule for resolving, but no ``finding_vulnerability``
row, since it has no CVE, and a deadline from ADR-0020's policy instead of BOD 26-04.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.provenance import Provenance
from app.integrations.gmp import NetworkSnapshot, NetworkVulnerability
from app.models.asset import Asset
from app.models.detection import Severity
from app.models.finding import (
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
from app.services.findings import VulnerabilityTally


def kind_of(item: NetworkVulnerability) -> FindingKind:
    return FindingKind.NETWORK_VULNERABILITY if item.cve else FindingKind.NETWORK_WEAKNESS


def assets_by_ip(db: Session) -> dict[str, uuid.UUID]:
    """The tenant's assets by address, present ones winning, then the most recently synced.

    A scanner sees addresses, not agents: this is how a network finding finds its asset, and so
    the exposure an engineer recorded for it (ADR-0013).
    """
    rows = db.execute(
        select(Asset.ip_address, Asset.id)
        .where(Asset.ip_address.is_not(None))
        .order_by(Asset.removed_at.is_(None), Asset.last_synced_at)
    ).all()
    return {ip: asset_id for ip, asset_id in rows if ip}


def _finding_observed(f: NetworkVulnerability) -> dict[str, Any]:
    return {
        "title": f.nvt_name,
        "severity": Severity(f.severity) if f.severity else None,
        "score": f.score,
        "host_name": f.host_name or f.host_ip,
        "tool_detected_at": f.detected_at,
    }


def _network_observed(f: NetworkVulnerability) -> dict[str, Any]:
    return {
        "nvt_name": f.nvt_name,
        "qod": f.qod,
        "solution_type": f.solution_type,
        "solution": f.solution,
        "task_id": f.task_id,
        "report_id": f.report_id,
    }


def apply_network_snapshot(
    db: Session,
    integration: Integration,
    snapshot: NetworkSnapshot,
    provenance: Provenance,
    source: uuid.UUID | None,
    addresses: dict[str, uuid.UUID],
) -> VulnerabilityTally:
    """Apply a scan snapshot to the integration's network findings. The caller holds the
    integration's row lock (concurrent syncs serialise) and commits."""
    now = utcnow()
    tally = VulnerabilityTally(run=uuid.uuid4(), complete=snapshot.complete, reason=snapshot.reason)
    existing = {
        f.source_ref: (f, n)
        for f, n in db.execute(
            select(Finding, FindingNetwork)
            .join(FindingNetwork, FindingNetwork.finding_id == Finding.id)
            .where(Finding.integration_id == integration.id, Finding.kind.in_(NETWORK_KINDS))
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
            continue
        handled.add(item.finding_id)
        tally.total += 1
        observed = _finding_observed(item)
        network = _network_observed(item)
        asset_id = addresses.get(item.host_ip)
        pair = existing.get(item.finding_id)
        if pair is None:
            finding_id = uuid.uuid4()
            db.add(
                Finding(
                    id=finding_id,
                    tenant_id=integration.tenant_id,
                    integration_id=integration.id,
                    kind=kind_of(item),
                    agent_id=None,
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
            db.flush()  # the details' foreign keys, and their kind trigger, need the finding
            if item.cve:
                db.add(
                    FindingVulnerability(
                        finding_id=finding_id,
                        tenant_id=integration.tenant_id,
                        cve=item.cve,
                        package_name=None,
                        under_evaluation=item.score is None,
                        category="Network",
                    )
                )
            db.add(
                FindingNetwork(
                    finding_id=finding_id,
                    tenant_id=integration.tenant_id,
                    host_ip=item.host_ip,
                    port=item.port,
                    protocol=item.protocol,
                    port_label=item.port_label,
                    nvt_oid=item.nvt_oid,
                    **network,
                )
            )
            event(finding_id, FindingEventKind.OPENED)
            tally.opened += 1
            key = item.severity or "unscored"
            tally.opened_by_severity[key] = tally.opened_by_severity.get(key, 0) + 1
            continue
        finding, details = pair
        for name, value in observed.items():
            if getattr(finding, name) != value:
                setattr(finding, name, value)
        for name, value in network.items():
            if getattr(details, name) != value:
                setattr(details, name, value)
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
        seen = snapshot.seen
        for ref, (finding, details) in existing.items():
            if (
                finding.status is FindingStatus.OPEN
                and ref not in seen
                and details.host_ip in snapshot.scanned_hosts  # scanned again: proof
            ):
                finding.status = FindingStatus.RESOLVED
                finding.resolved_at = now
                event(finding.id, FindingEventKind.RESOLVED)
                tally.resolved += 1
    db.flush()
    tally.open_now = (
        db.scalar(
            select(func.count()).where(
                Finding.integration_id == integration.id,
                Finding.kind.in_(NETWORK_KINDS),
                Finding.status == FindingStatus.OPEN,
            )
        )
        or 0
    )
    return tally
