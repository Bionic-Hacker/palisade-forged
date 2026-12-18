"""A Plan of Action and Milestones in NIST OSCAL 1.2.3 (ADR-0021).

One POA&M item per vulnerability finding: open ones with their deadline as the milestone, and
those closed in the last ``closed_days`` days, so a reader sees what was fixed as well as what is
left. Each item points to:

- an **observation**: what was found, by which tool, on which host, and when;
- a **risk**: the finding's severity, CVE facts, deadline and status. A risk exception in force is
  a ``deviation-approved`` risk, a request waiting for a decision ``deviation-requested``. Its
  remediation is the fix the tool names, with the deadline as a milestone, and its log records
  each time the finding opened, resolved or reopened.

Hosts are inventory items and the tools are components, in ``local-definitions``: Palisade has no
OSCAL system security plan to import, so the document names the system by the tenant's id.

What this is not: a FedRAMP POA&M. It uses no FedRAMP extensions, and FedRAMP's template asks for
fields Palisade does not hold (control mappings, vendor dependencies, a POA&M owner per item).
It is the vulnerability part of a POA&M, in a format tools can read and validate. Palisade never
claims compliance with any framework.

Every UUID except the document's is derived from Palisade's own ids, so the same finding keeps
the same item, risk and observation across exports, as OSCAL asks. The document's UUID changes
with every export, as OSCAL also asks, because the content may have changed.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.remediation import Policy, Tier
from app.models.approval import ApprovalRequest, ApprovalStatus
from app.models.asset import Asset
from app.models.finding import (
    LISTED_KINDS,
    Finding,
    FindingEvent,
    FindingKind,
    FindingNetwork,
    FindingStatus,
    FindingVulnerability,
)
from app.models.integration import Integration, IntegrationMode
from app.models.intel import CveIntel
from app.models.risk_exception import RiskException
from app.services.approvals import ApprovalAction

OSCAL_VERSION = "1.2.3"
# Palisade's own names for properties and facets OSCAL does not define. A namespace is a URI
# that identifies who defined the name; this one is the project's.
NS = "https://github.com/Bionic-Hacker/palisade-forged/ns/oscal"
# Stable UUIDs: a version 5 UUID from this namespace and Palisade's own id for the thing.
UUID_NS = uuid.uuid5(uuid.NAMESPACE_URL, NS)
CLOSED_DAYS_DEFAULT = 90
CLOSED_DAYS_MAX = 366

_TOOL = {"wazuh_indexer": "Wazuh", "wazuh": "Wazuh", "openvas": "Greenbone (OpenVAS)"}


def _id(kind: str, value: object) -> str:
    return str(uuid.uuid5(UUID_NS, f"{kind}:{value}"))


def _at(value: datetime) -> str:
    """OSCAL date-times carry a time zone: written in UTC, whatever the database session's."""
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _prop(name: str, value: object, *, ns: str | None = NS) -> dict[str, str]:
    prop = {"name": name, "value": str(value)}
    if ns:
        prop["ns"] = ns
    return prop


@dataclass
class Item:
    finding: Finding
    vulnerability: FindingVulnerability | None
    network: FindingNetwork | None
    integration: Integration
    intel: CveIntel | None
    asset: Asset | None


class NothingToExportError(Exception):
    """OSCAL requires at least one POA&M item; Palisade does not invent one."""


class PoamService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def build(
        self,
        *,
        tenant_id: uuid.UUID,
        tenant_name: str,
        include_simulated: bool = False,
        closed_days: int = CLOSED_DAYS_DEFAULT,
    ) -> dict[str, Any]:
        now = utcnow()
        items = self._items(now - timedelta(days=closed_days), include_simulated)
        ids = [i.finding.id for i in items]
        events = self._events(ids)
        exceptions = self._exceptions(ids, now)
        requested = self._requested(ids)

        simulated = any(i.integration.mode is not IntegrationMode.LIVE for i in items)
        title = f"Plan of Action and Milestones: {tenant_name}"
        if simulated:
            title += " (includes SIMULATED data)"
        open_count = sum(i.finding.status is FindingStatus.OPEN for i in items)

        poam: dict[str, Any] = {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": title,
                "last-modified": _at(now),
                "version": now.strftime("%Y%m%dT%H%M%SZ"),
                "oscal-version": OSCAL_VERSION,
                "props": [
                    _prop("generator", "Palisade Forged"),
                    _prop("open-items", open_count),
                    _prop("closed-items", len(items) - open_count),
                    _prop("closed-window-days", closed_days),
                    _prop("includes-simulated-data", str(simulated).lower()),
                ],
                "roles": [
                    {"id": "prepared-by", "title": "Prepared By"},
                    {"id": "system-owner", "title": "System Owner"},
                ],
                "parties": [
                    {
                        "uuid": _id("party", tenant_id),
                        "type": "organization",
                        "name": tenant_name,
                    },
                    {
                        "uuid": _id("party", "palisade-forged"),
                        "type": "organization",
                        "name": "Palisade Forged",
                        "remarks": "The platform that generated this document.",
                    },
                ],
                "responsible-parties": [
                    {"role-id": "prepared-by", "party-uuids": [_id("party", "palisade-forged")]},
                    {"role-id": "system-owner", "party-uuids": [_id("party", tenant_id)]},
                ],
                "remarks": (
                    "Vulnerability findings and their deadlines, generated by Palisade Forged. "
                    "Deadlines follow CISA BOD 26-04 for CVEs and the project's ADR-0020 for "
                    "scan results without one. This is not a FedRAMP POA&M and claims "
                    "compliance with no framework."
                ),
            },
            "system-id": {"identifier-type": "https://ietf.org/rfc/rfc4122", "id": str(tenant_id)},
            "poam-items": [],
        }
        if not items:
            raise NothingToExportError

        poam["local-definitions"] = self._local_definitions(items)
        observations, risks = [], []
        for item in items:
            f = item.finding
            observations.append(self._observation(item))
            risks.append(
                self._risk(item, events.get(f.id, []), exceptions.get(f.id), f.id in requested)
            )
            poam["poam-items"].append(self._poam_item(item))
        poam["observations"] = observations
        poam["risks"] = risks
        return {"plan-of-action-and-milestones": poam}

    # --- reading -----------------------------------------------------------------------------

    def _items(self, closed_since: datetime, include_simulated: bool) -> list[Item]:
        query: Any = (
            select(Finding, FindingVulnerability, FindingNetwork, Integration, CveIntel, Asset)
            .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
            .outerjoin(FindingNetwork, FindingNetwork.finding_id == Finding.id)
            .join(Integration, Integration.id == Finding.integration_id)
            .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
            .outerjoin(Asset, Asset.id == Finding.asset_id)
            .where(
                Finding.kind.in_(LISTED_KINDS),
                or_(
                    Finding.status == FindingStatus.OPEN,
                    Finding.resolved_at >= closed_since,
                ),
            )
            .order_by(Finding.due_at.asc().nulls_last(), Finding.opened_at, Finding.id)
        )
        if not include_simulated:
            query = query.where(Integration.mode == IntegrationMode.LIVE)
        return [Item(*row) for row in self.db.execute(query)]

    def _events(self, ids: list[uuid.UUID]) -> dict[uuid.UUID, list[FindingEvent]]:
        out: dict[uuid.UUID, list[FindingEvent]] = defaultdict(list)
        query = (
            select(FindingEvent)
            .where(FindingEvent.finding_id.in_(ids))
            .order_by(FindingEvent.at, FindingEvent.id)
        )
        for event in self.db.scalars(query):
            out[event.finding_id].append(event)
        return out

    def _exceptions(self, ids: list[uuid.UUID], now: datetime) -> dict[uuid.UUID, RiskException]:
        query = select(RiskException).where(
            RiskException.finding_id.in_(ids),
            RiskException.revoked_at.is_(None),
            RiskException.expires_at > now,
        )
        return {e.finding_id: e for e in self.db.scalars(query)}

    def _requested(self, ids: list[uuid.UUID]) -> set[uuid.UUID]:
        query = select(ApprovalRequest.target_id).where(
            ApprovalRequest.action == ApprovalAction.RISK_EXCEPTION,
            ApprovalRequest.status == ApprovalStatus.PENDING,
            ApprovalRequest.target_id.in_(ids),
        )
        return set(self.db.scalars(query))

    # --- writing -----------------------------------------------------------------------------

    def _local_definitions(self, items: list[Item]) -> dict[str, Any]:
        components: dict[uuid.UUID, dict[str, Any]] = {}
        inventory: dict[str, dict[str, Any]] = {}
        for item in items:
            integration = item.integration
            if integration.id not in components:
                tool = _TOOL.get(integration.connector, integration.connector)
                components[integration.id] = {
                    "uuid": _id("component", integration.id),
                    "type": "software",
                    "title": integration.name,
                    "description": f"{tool}, read by Palisade Forged.",
                    "props": [
                        _prop("connector", integration.connector),
                        _prop("provenance", integration.mode.value),
                    ],
                    "status": {"state": "operational"},
                }
            key, entry = self._inventory_entry(item)
            inventory.setdefault(key, entry)
        return {
            "components": list(components.values()),
            "inventory-items": list(inventory.values()),
        }

    @staticmethod
    def _inventory_key(item: Item) -> str:
        if item.asset is not None:
            return f"asset:{item.asset.id}"
        address = item.network.host_ip if item.network else None
        return f"host:{address or item.finding.host_name or 'unknown'}"

    def _inventory_entry(self, item: Item) -> tuple[str, dict[str, Any]]:
        key = self._inventory_key(item)
        props: list[dict[str, str]] = []
        name = item.finding.host_name
        address = item.network.host_ip if item.network else None
        if item.asset is not None:
            name = item.asset.hostname
            address = address or item.asset.ip_address
            props.append(_prop("exposure", item.asset.exposure))
            if item.asset.os_name:
                props.append(_prop("os-name", item.asset.os_name, ns=None))
        if address:
            props.append(_prop("ipv4-address", address, ns=None))
        if name and "." in name:
            props.append(_prop("fqdn", name, ns=None))
        entry: dict[str, Any] = {
            "uuid": _id("inventory", key),
            "description": name or address or "A host the scanner named only by address.",
        }
        if props:
            entry["props"] = props
        return key, entry

    def _observation(self, item: Item) -> dict[str, Any]:
        f = item.finding
        tool = _TOOL.get(item.integration.connector, item.integration.connector)
        where = f"{f.host_name or 'an unknown host'}"
        if item.network is not None:
            where += f", port {item.network.port_label}"
        if item.vulnerability is not None and item.vulnerability.package_name:
            where += f", package {item.vulnerability.package_name}"
            if item.vulnerability.package_version:
                where += f" {item.vulnerability.package_version}"
        props = [_prop("finding-kind", f.kind.value), _prop("palisade-finding-id", f.id)]
        if item.network is not None:
            props.append(_prop("scanner-test-oid", item.network.nvt_oid))
            if item.network.qod is not None:
                props.append(_prop("quality-of-detection", item.network.qod))
        return {
            "uuid": _id("observation", f.id),
            "title": f.title[:250],
            "description": f"{tool} reported this on {where}.",
            "props": props,
            "methods": ["TEST"],
            "types": ["finding"],
            "origins": [{"actors": [self._actor(item)]}],
            "subjects": [
                {
                    "subject-uuid": _id("inventory", self._inventory_key(item)),
                    "type": "inventory-item",
                }
            ],
            "collected": _at(f.opened_at),
        }

    @staticmethod
    def _actor(item: Item) -> dict[str, str]:
        return {"type": "tool", "actor-uuid": _id("component", item.integration.id)}

    def _risk(
        self,
        item: Item,
        events: list[FindingEvent],
        exception: RiskException | None,
        requested: bool,
    ) -> dict[str, Any]:
        f, v = item.finding, item.vulnerability
        cve = v.cve if v is not None else None
        if f.status == FindingStatus.RESOLVED:
            status = "closed"
        elif exception is not None:
            status = "deviation-approved"
        elif requested:
            status = "deviation-requested"
        else:
            status = "open"

        facts = [f"Severity {f.severity or 'not rated'}"]
        if f.score is not None:
            facts[0] += f" ({f.score:.1f})"
        if item.intel is not None and item.intel.kev:
            facts.append("in CISA's Known Exploited Vulnerabilities catalog")
        if f.remediation_basis:
            facts.append(f"deadline basis: {f.remediation_basis}")
        risk: dict[str, Any] = {
            "uuid": _id("risk", f.id),
            "title": f"{cve}: {f.title}"[:250] if cve else f.title[:250],
            "description": f"{f.title.rstrip('. ')}. " + "; ".join(facts) + ".",
            "statement": self._statement(item),
            "props": self._risk_props(item),
            "status": status,
            "origins": [{"actors": [self._actor(item)]}],
            "related-observations": [{"observation-uuid": _id("observation", f.id)}],
        }
        if cve:
            risk["threat-ids"] = [
                {
                    "system": "http://cve.mitre.org",
                    "id": f"https://www.cve.org/CVERecord?id={cve}",
                }
            ]
        facets = self._facets(item)
        if facets:
            risk["characterizations"] = [
                {"origin": {"actors": [self._actor(item)]}, "facets": facets}
            ]
        if f.due_at is not None:
            risk["deadline"] = _at(f.due_at)
        remediation = self._remediation(item)
        if remediation:
            risk["remediations"] = [remediation]
        log = self._log(f, events, exception)
        if log:
            risk["risk-log"] = {"entries": log}
        return risk

    @staticmethod
    def _statement(item: Item) -> str:
        f = item.finding
        exposure = item.asset.exposure if item.asset is not None else "unknown"
        where = {
            "exposed": "on a host reachable from the internet",
            "internal": "on an internal host",
        }.get(exposure, "on a host whose exposure has not been set")
        if f.kind is FindingKind.NETWORK_WEAKNESS:
            return f"A weakness found by a network scan {where}. It names no CVE."
        kind = "on a service" if f.kind is FindingKind.NETWORK_VULNERABILITY else "in a package"
        return f"A known vulnerability {kind} {where}."

    @staticmethod
    def _risk_props(item: Item) -> list[dict[str, str]]:
        f = item.finding
        props = [_prop("provenance", item.integration.mode.value)]
        if f.remediation_tier:
            props.append(_prop("deadline-tier", f.remediation_tier))
            props.append(_prop("deadline-tier-label", Tier(f.remediation_tier).label))
        if f.remediation_policy:
            props.append(_prop("deadline-policy", Policy(f.remediation_policy).value))
        if f.forensic_triage:
            props.append(_prop("forensic-triage", "true"))
        if f.due_at is not None and f.status == FindingStatus.OPEN and f.due_at < utcnow():
            props.append(_prop("overdue", "true"))
        return props

    @staticmethod
    def _facets(item: Item) -> list[dict[str, str]]:
        f, v, intel = item.finding, item.vulnerability, item.intel
        facets: list[dict[str, str]] = []
        if f.severity:
            facets.append({"name": "severity", "system": NS, "value": f.severity})
        if f.score is not None:
            version = v.score_version if v is not None else None
            system = f"http://www.first.org/cvss/v{version}" if version in ("3.0", "3.1") else NS
            name = "base-score" if system != NS else "scanner-score"
            facets.append({"name": name, "system": system, "value": f"{f.score:.1f}"})
        if intel is not None:
            facets.append({"name": "kev", "system": NS, "value": str(bool(intel.kev)).lower()})
            if intel.epss is not None:
                facets.append({"name": "epss", "system": NS, "value": f"{intel.epss:.5f}"})
        return facets

    @staticmethod
    def _remediation(item: Item) -> dict[str, Any] | None:
        f, v, n = item.finding, item.vulnerability, item.network
        if n is not None and n.solution:
            fix = n.solution
        elif v is not None and v.fixed_version:
            fix = f"Update {v.package_name or 'the package'} to {v.fixed_version} or later."
        elif v is not None and v.condition:
            fix = v.condition
        else:
            fix = "Apply the vendor's fix; the tool named none."
        response: dict[str, Any] = {
            "uuid": _id("remediation", f.id),
            "lifecycle": "completed" if f.status == FindingStatus.RESOLVED else "planned",
            "title": "Remediate",
            "description": fix[:2000],
        }
        if f.due_at is not None:
            response["tasks"] = [
                {
                    "uuid": _id("milestone", f.id),
                    "type": "milestone",
                    "title": f"Fixed by the deadline ({Tier(f.remediation_tier).label})"
                    if f.remediation_tier
                    else "Fixed by the deadline",
                    "timing": {"on-date": {"date": _at(f.due_at)}},
                }
            ]
        return response

    @staticmethod
    def _log(
        f: Finding, events: list[FindingEvent], exception: RiskException | None
    ) -> list[dict[str, Any]]:
        words = {
            "opened": "Opened",
            "resolved": "Resolved: no longer reported",
            "reopened": "Reopened",
        }
        entries: list[dict[str, Any]] = [
            {
                "uuid": _id("log", e.id),
                "title": words.get(e.kind.value, e.kind.value.title()),
                "start": _at(e.at),
                "status-change": "closed" if e.kind.value == "resolved" else "open",
            }
            for e in events
        ]
        if exception is not None:
            entries.append(
                {
                    "uuid": _id("log", exception.id),
                    "title": f"Risk accepted for {exception.days} days",
                    "description": (
                        f"Requested by {exception.requested_by_label}, approved by "
                        f"{exception.approved_by_label}: {exception.reason}"
                    )[:2000],
                    "start": _at(exception.granted_at),
                    "end": _at(exception.expires_at),
                    "status-change": "deviation-approved",
                }
            )
        return sorted(entries, key=lambda e: str(e["start"]))

    def _poam_item(self, item: Item) -> dict[str, Any]:
        f, v = item.finding, item.vulnerability
        cve = v.cve if v is not None else None
        where = f.host_name or "an unknown host"
        if item.network is not None:
            where += f" ({item.network.port_label})"
        elif v is not None and v.package_name:
            where += f" ({v.package_name})"
        return {
            "uuid": _id("poam-item", f.id),
            "title": (f"{cve} on {where}" if cve else f"{f.title} on {where}")[:250],
            "description": f"{f.title.rstrip('. ')}. Found {_at(f.opened_at)[:10]} on {where}.",
            "props": [
                _prop("poam-id", f"PF-{str(f.id)[:8].upper()}"),
                _prop("status", f.status.value),
            ],
            "origins": [{"actors": [self._actor(item)]}],
            "related-observations": [{"observation-uuid": _id("observation", f.id)}],
            "related-risks": [{"risk-uuid": _id("risk", f.id)}],
        }
