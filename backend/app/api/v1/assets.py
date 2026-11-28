"""The asset inventory API (ADR-0009). Read-only: assets arrive through an integration's sync."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.authz import Principal, require_permission
from app.core.provenance import Provenance
from app.db.session import get_db
from app.schemas.assets import AssetList, AssetOut
from app.security.permissions import Permission
from app.services.assets import AssetService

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
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AssetList:
    return AssetService(db).list(
        q=q,
        status=status,
        provenance=provenance,
        integration_id=integration_id,
        include_removed=include_removed,
        limit=limit,
        offset=offset,
    )


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(
    asset_id: uuid.UUID,
    _: Principal = Depends(can_read),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AssetOut:
    return AssetService(db).get(asset_id)
