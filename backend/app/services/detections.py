"""Reading detections (ADR-0010). Writing happens only through an integration's alert sync."""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.errors import ApiError
from app.core.provenance import Provenance
from app.models.detection import Detection, Severity
from app.models.integration import Integration
from app.schemas.detections import DetectionList, DetectionOut, SeverityCounts
from app.services.assets import escape_like


def to_out(d: Detection, integration: Integration) -> DetectionOut:
    return DetectionOut(
        id=d.id,
        detected_at=d.detected_at,
        severity=d.severity,
        rule_id=d.rule_id,
        rule_level=d.rule_level,
        title=d.title,
        rule_groups=list(d.rule_groups),
        mitre_techniques=list(d.mitre_techniques),
        mitre_tactics=list(d.mitre_tactics),
        host_name=d.host_name,
        host_ip=d.host_ip,
        agent_id=d.agent_id,
        asset_id=d.asset_id,
        location=d.location,
        full_log=d.full_log,
        provenance=d.provenance,
        integration_id=d.integration_id,
        integration_name=integration.name,
        connector=integration.connector,
        source_ref=d.source_ref or "",
        observed_at=d.observed_at,
    )


class DetectionService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def _last_24_hours(self) -> SeverityCounts:
        since = utcnow() - timedelta(hours=24)
        rows = self.db.execute(
            select(Detection.severity, func.count())
            .where(Detection.detected_at >= since)
            .group_by(Detection.severity)
        ).all()
        counts = {s.value: 0 for s in Severity}
        for severity, n in rows:
            counts[Severity(severity).value] = n
        return SeverityCounts(**counts)

    def list(
        self,
        *,
        q: str | None = None,
        severity: list[Severity] | None = None,
        technique: str | None = None,
        asset_id: uuid.UUID | None = None,
        provenance: Provenance | None = None,
        since_hours: int | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> DetectionList:
        query: Select[Detection, Integration] = select(Detection, Integration).join(
            Integration, Integration.id == Detection.integration_id
        )
        if q:
            pattern = f"%{escape_like(q.strip())}%"
            query = query.where(
                or_(
                    Detection.title.ilike(pattern, escape="\\"),
                    Detection.host_name.ilike(pattern, escape="\\"),
                    Detection.host_ip.ilike(pattern, escape="\\"),
                    Detection.rule_id == q.strip(),
                )
            )
        if severity:
            query = query.where(Detection.severity.in_(severity))
        if technique:
            query = query.where(Detection.mitre_techniques.contains([technique.upper()]))
        if asset_id:
            query = query.where(Detection.asset_id == asset_id)
        if provenance:
            query = query.where(Detection.provenance == provenance)
        if since_hours:
            query = query.where(Detection.detected_at >= utcnow() - timedelta(hours=since_hours))
        total = self.db.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = self.db.execute(
            query.order_by(Detection.detected_at.desc(), Detection.source_ref.desc())
            .limit(limit)
            .offset(offset)
        ).all()
        return DetectionList(
            items=[to_out(d, i) for d, i in rows], total=total, last_24_hours=self._last_24_hours()
        )

    def get(self, detection_id: uuid.UUID) -> DetectionOut:
        row = self.db.execute(
            select(Detection, Integration)
            .join(Integration, Integration.id == Detection.integration_id)
            .where(Detection.id == detection_id)
        ).first()
        if row is None:
            raise ApiError(404, "not_found", "Detection not found")
        return to_out(row[0], row[1])
