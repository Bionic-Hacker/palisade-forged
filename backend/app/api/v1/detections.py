"""The detections API (ADR-0010). Read-only: detections arrive through an integration's sync."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.provenance import Provenance
from app.db.session import get_db
from app.models.detection import Severity
from app.schemas.detections import DetectionList, DetectionOut
from app.security.permissions import Permission
from app.services.detections import DetectionService

router = APIRouter(prefix="/detections", tags=["detections"])
can_read = require_permission(Permission.ALERTS_READ)


@router.get("", response_model=DetectionList)
def list_detections(
    q: str | None = Query(default=None, max_length=100),
    severity: list[Severity] | None = Query(default=None),  # noqa: B008
    technique: str | None = Query(default=None, pattern=r"^[Tt]\d{4}(\.\d{3})?$"),
    asset_id: uuid.UUID | None = None,
    provenance: Provenance | None = None,
    since_hours: int | None = Query(default=None, ge=1, le=24 * 365),
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100_000),
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> DetectionList:
    return DetectionService(db).list(
        q=q,
        severity=severity,
        technique=technique,
        asset_id=asset_id,
        provenance=provenance,
        since_hours=since_hours,
        limit=limit,
        offset=offset,
    )


@router.get("/{detection_id}", response_model=DetectionOut)
def get_detection(
    detection_id: uuid.UUID,
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> DetectionOut:
    return DetectionService(db).get(detection_id)
