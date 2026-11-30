"""The asset inventory (ADR-0009). An integration's sync writes what the tool observes; a person
writes only one thing, the host's internet exposure (ADR-0013), and every change is audited."""

from __future__ import annotations

import uuid

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.core.authz import Principal
from app.core.clock import utcnow
from app.core.errors import ApiError
from app.core.provenance import Provenance
from app.core.remediation import Exposure
from app.models.asset import Asset
from app.models.audit import AuditResult
from app.models.integration import Integration
from app.schemas.assets import AssetCounts, AssetList, AssetOut, ExposureUpdate
from app.services import audit, deadlines
from app.services.audit import AuditAction, RequestContext

KNOWN_STATUSES = ("active", "disconnected", "never_connected")


def escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def to_out(asset: Asset, integration: Integration) -> AssetOut:
    return AssetOut(
        id=asset.id,
        hostname=asset.hostname,
        ip_address=asset.ip_address,
        os_name=asset.os_name,
        os_version=asset.os_version,
        os_platform=asset.os_platform,
        agent_status=asset.agent_status,
        agent_version=asset.agent_version,
        groups=list(asset.groups),
        registered_at=asset.registered_at,
        last_seen_at=asset.last_seen_at,
        first_synced_at=asset.first_synced_at,
        last_synced_at=asset.last_synced_at,
        removed_at=asset.removed_at,
        provenance=asset.provenance,
        integration_id=asset.integration_id,
        integration_name=integration.name,
        connector=integration.connector,
        source_ref=asset.source_ref or "",
        observed_at=asset.observed_at,
        exposure=Exposure(asset.exposure),
        exposure_set_by=asset.exposure_set_by_label,
        exposure_set_at=asset.exposure_set_at,
    )


class AssetService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def _counts(self) -> AssetCounts:
        rows = self.db.execute(
            select(Asset.agent_status, Asset.removed_at.is_(None), func.count()).group_by(
                Asset.agent_status, Asset.removed_at.is_(None)
            )
        ).all()
        counts = {"active": 0, "disconnected": 0, "never_connected": 0, "other": 0}
        removed = 0
        for status, present, n in rows:
            if not present:
                removed += n
            else:
                counts[status if status in KNOWN_STATUSES else "other"] += n
        return AssetCounts(total=sum(counts.values()), removed=removed, **counts)

    def list(
        self,
        *,
        q: str | None = None,
        status: str | None = None,
        provenance: Provenance | None = None,
        integration_id: uuid.UUID | None = None,
        include_removed: bool = False,
        limit: int = 200,
        offset: int = 0,
    ) -> AssetList:
        query: Select[Asset, Integration] = select(Asset, Integration).join(
            Integration, Integration.id == Asset.integration_id
        )
        if not include_removed:
            query = query.where(Asset.removed_at.is_(None))
        if q:
            pattern = f"%{escape_like(q.strip())}%"
            query = query.where(
                or_(
                    Asset.hostname.ilike(pattern, escape="\\"),
                    Asset.ip_address.ilike(pattern, escape="\\"),
                    Asset.os_name.ilike(pattern, escape="\\"),
                )
            )
        if status:
            query = query.where(Asset.agent_status == status)
        if provenance:
            query = query.where(Asset.provenance == provenance)
        if integration_id:
            query = query.where(Asset.integration_id == integration_id)
        total = self.db.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = self.db.execute(
            query.order_by(Asset.hostname, Asset.id).limit(limit).offset(offset)
        ).all()
        return AssetList(items=[to_out(a, i) for a, i in rows], total=total, counts=self._counts())

    def get(self, asset_id: uuid.UUID) -> AssetOut:
        row = self.db.execute(
            select(Asset, Integration)
            .join(Integration, Integration.id == Asset.integration_id)
            .where(Asset.id == asset_id)
        ).first()
        if row is None:
            raise ApiError(404, "not_found", "Asset not found")
        return to_out(row[0], row[1])

    def set_exposure(
        self,
        principal: Principal,
        asset_id: uuid.UUID,
        body: ExposureUpdate,
        ctx: RequestContext,
    ) -> AssetOut:
        """Record whether the host is reachable from the internet, audit it, and work out its
        findings' deadlines again (BOD 26-04 counts exposure first)."""
        asset = self.db.scalar(select(Asset).where(Asset.id == asset_id).with_for_update())
        if asset is None:
            raise ApiError(404, "not_found", "Asset not found")
        before = asset.exposure
        if before != body.exposure:
            asset.exposure = body.exposure
            asset.exposure_set_by_label = principal.user.email
            asset.exposure_set_at = utcnow()
            self.db.flush()  # the recompute reads the exposure from the database
            changed = deadlines.recompute(self.db, asset_id=asset.id)
            audit.record(
                self.db,
                action=AuditAction.ASSET_EXPOSURE_SET,
                result=AuditResult.SUCCESS,
                actor=principal.user,
                ctx=ctx,
                resource_type="asset",
                resource_id=str(asset.id),
                details={
                    "hostname": asset.hostname,
                    "from": before,
                    "to": body.exposure,
                    "reason": body.reason,
                    "deadlines_changed": changed,
                },
            )
            self.db.commit()
        return self.get(asset_id)
