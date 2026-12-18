"""FedRAMP vulnerability evaluation and the VER reports (ADR-0022).

Evaluations: an engineer records, per finding, FedRAMP's three judgments (VER-EVA): likely
exploitable (LEV), internet-reachable (IRV) and the Potential Agency Impact N-rating (PAIN), or
that it is a false positive, with how far it has been mitigated and when the rating is planned to
come down next. Every evaluation is kept; the latest is the current one.

Reports, in the JSON Schemas FedRAMP publishes (2026-06-24):

- Vulnerability Detail Report (VER-RPT-VDT): every vulnerability not accepted, open or closed in
  the period.
- Accepted Vulnerability Info (VER-RPT-AVI): every accepted one, with why. Accepted means a risk
  exception in force (ADR-0014), or not fully mitigated or remediated within 192 days of its
  first evaluation (VER-TFR-MAV).

By default a report starts where the last one of its kind ended (VER-RPT-PER: all activity since
the previous report), and the first one covers the last month (VER-TFR-MHR).

Palisade is not a FedRAMP certified cloud service and claims no compliance. These reports are its
data in FedRAMP's format, so an organisation that needs them can produce them.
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
from app.core.errors import ApiError
from app.core.fedramp import ACCEPT_AFTER, overdue
from app.models.asset import Asset
from app.models.fedramp import CertificationClass, FedrampSettings, FindingEvaluation, Mitigation
from app.models.finding import (
    LISTED_KINDS,
    Finding,
    FindingKind,
    FindingNetwork,
    FindingStatus,
    FindingVulnerability,
)
from app.models.integration import Integration, IntegrationMode
from app.models.intel import CveIntel
from app.models.risk_exception import RiskException
from app.models.user import User

REPORT_KINDS = ("vdt", "avi")
FIRST_REPORT = timedelta(days=31)
MAX_PERIOD = timedelta(days=366)
_TOOL = {"wazuh_indexer": "Wazuh", "wazuh": "Wazuh", "openvas": "Greenbone (OpenVAS)"}
_DISPOSITION = {Mitigation.FULL: "Fully Mitigated", Mitigation.PARTIAL: "Partially Mitigated"}


def _at(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class EvaluationInput:
    internet_reachable: bool
    likely_exploitable: bool
    pain: int | None
    false_positive: bool
    mitigation: Mitigation
    potential_agency_impact: str | None
    notes: str | None
    next_reduction_at: datetime | None
    next_reduction_target: int | None


@dataclass
class Row:
    finding: Finding
    vulnerability: FindingVulnerability | None
    network: FindingNetwork | None
    integration: Integration
    intel: CveIntel | None
    asset: Asset | None


class FedrampService:
    def __init__(self, db: Session) -> None:
        self.db = db

    # --- evaluations ---------------------------------------------------------------------

    def evaluate(self, finding_id: uuid.UUID, data: EvaluationInput, by: User) -> FindingEvaluation:
        finding = self.db.scalar(
            select(Finding).where(Finding.id == finding_id, Finding.kind.in_(LISTED_KINDS))
        )
        if finding is None:
            raise ApiError(404, "finding_not_found", "No such finding.")
        if data.false_positive:
            if data.pain is not None or data.next_reduction_at is not None:
                raise ApiError(
                    422,
                    "false_positive_unrated",
                    "A false positive has no rating and no planned reduction: FedRAMP asks "
                    "that none be invented for it.",
                )
        elif data.pain is None:
            raise ApiError(422, "pain_required", "Give a Potential Agency Impact N-rating, 0 to 5.")
        if (data.next_reduction_at is None) != (data.next_reduction_target is None):
            raise ApiError(
                422,
                "next_reduction_incomplete",
                "A planned reduction needs both a date and the rating it brings it down to.",
            )
        now = utcnow()
        if data.next_reduction_at is not None:
            if data.pain is None or not (0 <= (data.next_reduction_target or 0) < data.pain):
                raise ApiError(
                    422,
                    "next_reduction_not_lower",
                    "The planned rating must be lower than the current one.",
                )
            if data.next_reduction_at <= now:
                raise ApiError(422, "next_reduction_past", "A planned reduction is in the future.")
        evaluation = FindingEvaluation(
            tenant_id=finding.tenant_id,
            finding_id=finding.id,
            evaluated_at=now,
            evaluated_by_id=by.id,
            evaluated_by_label=by.display_name or by.email,
            internet_reachable=data.internet_reachable,
            likely_exploitable=data.likely_exploitable,
            pain=data.pain,
            false_positive=data.false_positive,
            mitigation=data.mitigation.value,
            potential_agency_impact=data.potential_agency_impact,
            notes=data.notes,
            next_reduction_at=data.next_reduction_at,
            next_reduction_target=data.next_reduction_target,
        )
        self.db.add(evaluation)
        self.db.flush()
        return evaluation

    def history(self, finding_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[FindingEvaluation]]:
        """Every evaluation of each finding, oldest first."""
        out: dict[uuid.UUID, list[FindingEvaluation]] = defaultdict(list)
        if not finding_ids:
            return out
        query = (
            select(FindingEvaluation)
            .where(FindingEvaluation.finding_id.in_(finding_ids))
            .order_by(FindingEvaluation.evaluated_at, FindingEvaluation.id)
        )
        for evaluation in self.db.scalars(query):
            out[evaluation.finding_id].append(evaluation)
        return out

    def unevaluated(self) -> int:
        """Open findings from live tools that nobody has evaluated yet."""
        evaluated = select(FindingEvaluation.finding_id)
        query = (
            select(Finding.id)
            .join(Integration, Integration.id == Finding.integration_id)
            .where(
                Finding.kind.in_(LISTED_KINDS),
                Finding.status == FindingStatus.OPEN,
                Integration.mode == IntegrationMode.LIVE,
                Finding.id.not_in(evaluated),
            )
        )
        return len(self.db.scalars(query).all())

    # --- settings ------------------------------------------------------------------------

    def settings(self, tenant_id: uuid.UUID) -> FedrampSettings | None:
        return self.db.get(FedrampSettings, tenant_id)

    def save_settings(
        self,
        tenant_id: uuid.UUID,
        *,
        certification_class: CertificationClass,
        package_uri: str | None,
        by: User,
    ) -> FedrampSettings:
        row = self.settings(tenant_id)
        if row is None:
            row = FedrampSettings(tenant_id=tenant_id)
            self.db.add(row)
        row.certification_class = certification_class.value
        row.package_uri = package_uri
        row.updated_at = utcnow()
        row.updated_by_label = by.display_name or by.email
        self.db.flush()
        return row

    # --- reports -------------------------------------------------------------------------

    def period(
        self, tenant_id: uuid.UUID, kind: str, start: datetime | None, end: datetime | None
    ) -> tuple[datetime, datetime, bool]:
        """The report's period, and whether it is the default one that continues from the
        last report of this kind (only then does exporting it move the cursor)."""
        settings = self.settings(tenant_id)
        end = end or utcnow()
        default = start is None
        if start is None:
            last = getattr(settings, f"{kind}_reported_to", None) if settings else None
            start = last or end - FIRST_REPORT
        if start >= end:
            raise ApiError(422, "period_empty", "The period must end after it starts.")
        if end - start > MAX_PERIOD:
            raise ApiError(422, "period_too_long", "A report covers at most 366 days.")
        return start, end, default

    def report(
        self,
        tenant_id: uuid.UUID,
        kind: str,
        start: datetime,
        end: datetime,
        *,
        include_simulated: bool = False,
    ) -> dict[str, Any]:
        settings = self.settings(tenant_id)
        if settings is None or not settings.package_uri:
            raise ApiError(
                409,
                "fedramp_not_configured",
                "Set the Certification Package Overview link first (Manager Report, FedRAMP "
                "settings): every FedRAMP report names it.",
            )
        cls = CertificationClass(settings.certification_class)
        now = utcnow()
        rows = self._rows(start, end, include_simulated)
        ids = [r.finding.id for r in rows]
        history = self.history(ids)
        exceptions = self._exceptions(ids, now)

        vulnerabilities: list[dict[str, Any]] = []
        accepted: list[dict[str, Any]] = []
        for row in rows:
            evaluations = history.get(row.finding.id, [])
            detail = self._detail(row, evaluations, cls, now)
            reason = self._acceptance(row, evaluations, exceptions.get(row.finding.id), now)
            if reason is None:
                vulnerabilities.append(detail)
            else:
                accepted.append({"vulnerabilityDetail": detail, "acceptanceRationale": reason})
        body: dict[str, Any] = {
            "certificationPackageOverviewUri": settings.package_uri,
            "reportPeriod": {"from": _at(start), "to": _at(end)},
        }
        if kind == "vdt":
            body["vulnerabilities"] = vulnerabilities
        else:
            body["acceptedVulnerabilities"] = accepted
        return body

    def mark_reported(self, tenant_id: uuid.UUID, kind: str, end: datetime) -> None:
        settings = self.settings(tenant_id)
        if settings is not None:
            setattr(settings, f"{kind}_reported_to", end)
            self.db.flush()

    def _rows(self, start: datetime, end: datetime, include_simulated: bool) -> list[Row]:
        """Findings that were open at any point in the period: still open, or resolved within
        it. From live tools only, unless simulated data is asked for (a demo), and then every
        simulated entry says so (_detail)."""
        query: Any = (
            select(Finding, FindingVulnerability, FindingNetwork, Integration, CveIntel, Asset)
            .outerjoin(FindingVulnerability, FindingVulnerability.finding_id == Finding.id)
            .outerjoin(FindingNetwork, FindingNetwork.finding_id == Finding.id)
            .join(Integration, Integration.id == Finding.integration_id)
            .outerjoin(CveIntel, CveIntel.cve == FindingVulnerability.cve)
            .outerjoin(Asset, Asset.id == Finding.asset_id)
            .where(
                Finding.kind.in_(LISTED_KINDS),
                Finding.opened_at < end,
                or_(Finding.status == FindingStatus.OPEN, Finding.resolved_at >= start),
            )
            .order_by(Finding.opened_at, Finding.id)
        )
        if not include_simulated:
            query = query.where(Integration.mode == IntegrationMode.LIVE)
        return [Row(*r) for r in self.db.execute(query)]

    def _exceptions(self, ids: list[uuid.UUID], now: datetime) -> dict[uuid.UUID, RiskException]:
        if not ids:
            return {}
        query = select(RiskException).where(
            RiskException.finding_id.in_(ids),
            RiskException.revoked_at.is_(None),
            RiskException.expires_at > now,
        )
        return {e.finding_id: e for e in self.db.scalars(query)}

    @staticmethod
    def _acceptance(
        row: Row,
        evaluations: list[FindingEvaluation],
        exception: RiskException | None,
        now: datetime,
    ) -> str | None:
        """Why a vulnerability is accepted, or None if it is not."""
        if row.finding.status != FindingStatus.OPEN:
            return None
        if exception is not None:
            return (
                f"Risk accepted until {exception.expires_at.date().isoformat()}: "
                f"{exception.reason} (requested by {exception.requested_by_label}, approved by "
                f"{exception.approved_by_label})."
            )
        if not evaluations or evaluations[-1].false_positive:
            return None
        latest, first = evaluations[-1], evaluations[0]
        if Mitigation(latest.mitigation) is not Mitigation.FULL and now - first.evaluated_at >= (
            ACCEPT_AFTER
        ):
            return (
                "Not fully mitigated or remediated within 192 days of evaluation "
                f"({first.evaluated_at.date().isoformat()}), so categorized as accepted "
                "(VER-TFR-MAV)."
            )
        return None

    @staticmethod
    def _description(row: Row) -> str:
        f, v, n = row.finding, row.vulnerability, row.network
        title = f.title.rstrip(". ")
        subject = f"{v.cve}: {title}" if v is not None and v.cve else title
        where = f.host_name or "a host"
        if v is not None and v.package_name:
            where = f"{v.package_name} {v.package_version or ''}".strip() + f" on {where}"
        elif n is not None:
            where = f"a network service on {where}"
        return f"{subject}. Found in {where}."[:4000]

    def _detail(
        self,
        row: Row,
        evaluations: list[FindingEvaluation],
        cls: CertificationClass,
        now: datetime,
    ) -> dict[str, Any]:
        f = row.finding
        tool = _TOOL.get(row.integration.connector, row.integration.connector)
        simulated = row.integration.mode is not IntegrationMode.LIVE
        detail: dict[str, Any] = {
            "providerTrackingId": f"PF-SIM-{f.id}" if simulated else f"PF-{f.id}",
            "detection": {
                "detectedAt": _at(f.opened_at),
                "detectionSource": f"{tool} ({row.integration.name})",
            },
            "vulnerabilityDescription": self._description(row),
        }
        supplementary = self._supplementary(row)
        if simulated:
            supplementary.insert(0, "SIMULATED data for a demo, not from a real tool.")
        if evaluations:
            latest = evaluations[-1]
            detail["evaluationCompletedAt"] = _at(evaluations[0].evaluated_at)
            detail["isInternetReachable"] = latest.internet_reachable
            detail["isLikelyExploitable"] = latest.likely_exploitable
            if latest.potential_agency_impact:
                detail["potentialAgencyImpact"] = latest.potential_agency_impact
            if latest.notes:
                supplementary.append(latest.notes)
            if latest.false_positive:
                detail["finalDisposition"] = "False Positive"
            else:
                pain = latest.pain if latest.pain is not None else 5
                detail["currentRating"] = pain
                reductions = _reductions(evaluations)
                if reductions:
                    detail["painReductionEvents"] = reductions
                if latest.next_reduction_at is not None:
                    detail["projectedNextReduction"] = {
                        "estimatedAt": _at(latest.next_reduction_at),
                        "targetRating": latest.next_reduction_target,
                    }
                if f.status == FindingStatus.OPEN:
                    state = overdue(
                        cls,
                        pain=pain,
                        lev=latest.likely_exploitable,
                        irv=latest.internet_reachable,
                        rated_at=_rated_at(evaluations),
                        now=now,
                        next_reduction_at=latest.next_reduction_at,
                    )
                    if state is not None:
                        detail["overdueStatus"] = {"isOverdue": state.is_overdue}
                        if state.explanation:
                            detail["overdueStatus"]["explanation"] = state.explanation
                mitigated = _DISPOSITION.get(Mitigation(latest.mitigation))
                if mitigated and f.status == FindingStatus.OPEN:
                    detail["finalDisposition"] = mitigated
        else:
            supplementary.append("Not yet evaluated for exploitability, reachability or impact.")
        if f.status == FindingStatus.RESOLVED:
            detail["finalDisposition"] = "Remediated"
        if supplementary:
            detail["supplementaryRiskInformation"] = " ".join(supplementary)[:4000]
        return detail

    @staticmethod
    def _supplementary(row: Row) -> list[str]:
        f, intel = row.finding, row.intel
        notes = []
        if f.kind == FindingKind.NETWORK_WEAKNESS:
            notes.append("A network scan result that names no CVE.")
        if intel is not None and intel.kev:
            notes.append("Listed in CISA's Known Exploited Vulnerabilities catalog.")
        if f.due_at is not None and f.remediation_policy:
            policy = "CISA BOD 26-04" if f.remediation_policy == "bod-26-04" else "ADR-0020"
            notes.append(f"Remediation deadline under {policy}: {f.due_at.date().isoformat()}.")
        if f.status == FindingStatus.RESOLVED and f.resolved_at is not None:
            notes.append(f"No longer detected since {f.resolved_at.date().isoformat()}.")
        return notes


def _rated_at(evaluations: list[FindingEvaluation]) -> datetime:
    """When the current rating was set: the evaluation that last changed it."""
    current = evaluations[-1].pain
    rated = evaluations[-1].evaluated_at
    for evaluation in reversed(evaluations):
        if evaluation.pain != current:
            break
        rated = evaluation.evaluated_at
    return rated


def _reductions(evaluations: list[FindingEvaluation]) -> list[dict[str, Any]]:
    """Each evaluation that lowered the rating (VER-RPT-VDT item 7)."""
    out, previous = [], None
    for evaluation in evaluations:
        if evaluation.pain is None:
            continue
        if previous is not None and evaluation.pain < previous:
            out.append({"reducedAt": _at(evaluation.evaluated_at), "rating": evaluation.pain})
        previous = evaluation.pain
    return out
