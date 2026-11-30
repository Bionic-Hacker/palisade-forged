"""The asset inventory API (ADR-0009). Read-only: assets arrive through an integration's sync."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.provenance import Provenance
from app.db.session import get_db
from app.schemas.assets import AssetList, AssetOut
from app.schemas.vulnerabilities import AssetVulnerabilityCounts
from app.security.permissions import Permission
from app.services.assets import AssetService
from app.services.findings import VulnerabilityService

router = APIRouter(prefix="/assets", tags=["assets"])
can_read = require_permission(Permission.ASSETS_READ)


@router.get("", response_model=AssetList)
def list_assets(
    q: str | None = Query(default=None, max_length=100),
    status: str | None = Query(default=None, max_length=32, pattern=r"^[a-z_]+$"),
    provenance: Provenance | None = None,
    integration_id: uuid.UUID | None = None,
    include_removed: bool = False,
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AssetList:
    result = AssetService(db).list(
        q=q,
        status=status,
        provenance=provenance,
        integration_id=integration_id,
        include_removed=include_removed,
        limit=limit,
        offset=offset,
    )
    _with_vulnerability_counts(principal, db, result.items)
    return result


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(
    asset_id: uuid.UUID,
    principal: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AssetOut:
    asset = AssetService(db).get(asset_id)
    _with_vulnerability_counts(principal, db, [asset])
    return asset


def _with_vulnerability_counts(principal: Principal, db: Session, assets: list[AssetOut]) -> None:
    """Open vulnerability counts, for a role that may read vulnerabilities (ADR-0012)."""
    if not principal.can(Permission.VULNERABILITIES_READ):
        return
    counts = VulnerabilityService(db).open_counts_by_asset([a.id for a in assets])
    for asset in assets:
        asset.open_vulnerabilities = counts.get(asset.id, AssetVulnerabilityCounts())
