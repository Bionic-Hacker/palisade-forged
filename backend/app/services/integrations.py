"""The integration registry (ADR-0006).

What it guarantees:
  * credentials are write-only: sealed on arrival, bound to their integration row, never
    returned, never logged, never audited (only a keyed fingerprint), and destroyed on disconnect;
  * changing an integration's address destroys its credential. A credential issued for one
    server is never sent to a different one, so editing the address cannot exfiltrate it;
  * TLS verification cannot be turned off in a deployed environment;
  * pausing or disconnecting a LIVE integration needs a second engineer (four eyes): it blinds
    monitoring. SIMULATED integrations touch nothing real and change at once;
  * a health probe is an outbound connection, so it goes through the SSRF-safe probe
    (app/integrations/probe.py) and a per-user rate limit; a refused address is audited;
  * every health check is stored with its provenance: LIVE for a real tool, SIMULATED for a
    simulated one (which makes no network call at all).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.authz import Principal
from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import ApiError
from app.core.provenance import Provenance, check_label
from app.integrations.catalog import (
    CONNECTORS,
    Connector,
    CredentialKind,
    HealthCheck,
    Ingestion,
)
from app.integrations.probe import (
    ProbeOutcome,
    ProbeResult,
    Target,
    UnsafeTargetError,
    parse_target,
)
from app.integrations.probe import probe as run_probe
from app.models.approval import ApprovalRequest
from app.models.audit import AuditResult
from app.models.integration import (
    Health,
    Integration,
    IntegrationHealthCheck,
    IntegrationMode,
    IntegrationStatus,
)
from app.models.user import User
from app.schemas.approvals import ApprovalOut
from app.schemas.integrations import (
    ConnectorOut,
    HealthCheckOut,
    IntegrationCreate,
    IntegrationOut,
    IntegrationUpdate,
)
from app.security.secrets import SecretBox
from app.services import audit
from app.services.approvals import ApprovalAction, ApprovalService, Executor
from app.services.audit import AuditAction, RequestContext

Prober = Callable[..., ProbeResult]


def not_found() -> ApiError:
    return ApiError(404, "not_found", "Integration not found")


def connector_out(c: Connector) -> ConnectorOut:
    return ConnectorOut(
        key=c.key,
        name=c.name,
        category=c.category,
        open_source=c.open_source,
        ingestion=c.ingestion,
        health_check=c.health_check,
        credential=c.credential,
        produces=sorted(c.produces),
        summary=c.summary,
        default_port=c.default_port,
    )


def data_provenance(integration: Integration, connector: Connector) -> Provenance:
    if integration.mode is IntegrationMode.SIMULATED:
        return Provenance.SIMULATED
    return Provenance.IMPORTED if connector.ingestion is Ingestion.IMPORT else Provenance.LIVE


def to_out(integration: Integration) -> IntegrationOut:
    c = CONNECTORS[integration.connector]
    return IntegrationOut(
        id=integration.id,
        connector=integration.connector,
        connector_name=c.name,
        name=integration.name,
        base_url=integration.base_url,
        mode=integration.mode,
        data_provenance=data_provenance(integration, c),
        status=integration.status,
        verify_tls=integration.verify_tls,
        credential_set=integration.credential_sealed is not None,
        credential_fingerprint=integration.credential_fingerprint,
        credential_set_at=integration.credential_set_at,
        health=integration.health,
        health_detail=integration.health_detail,
        last_checked_at=integration.last_checked_at,
        created_by=integration.created_by_label,
        created_at=integration.created_at,
        updated_at=integration.updated_at,
        disconnected_at=integration.disconnected_at,
    )


class IntegrationService:
    def __init__(
        self,
        *,
        db: Session,
        settings: Settings,
        ctx: RequestContext,
        box: SecretBox,
        prober: Prober = run_probe,
    ) -> None:
        self.db = db
        self.settings = settings
        self.ctx = ctx
        self.box = box
        self.prober = prober

    # --- helpers --------------------------------------------------------------------------

    def _audit(
        self,
        action: AuditAction,
        actor: User,
        integration: Integration,
        result: AuditResult = AuditResult.SUCCESS,
        **details: object,
    ) -> None:
        audit.record(
            self.db,
            action=action,
            result=result,
            actor=actor,
            ctx=self.ctx,
            resource_type="integration",
            resource_id=str(integration.id),
            details={"connector": integration.connector, "name": integration.name, **details},
        )

    def _get(self, integration_id: uuid.UUID, *, lock: bool = False) -> Integration:
        found = self.db.get(Integration, integration_id, with_for_update=lock)
        if found is None:
            raise not_found()
        return found

    def _connector(self, key: str) -> Connector:
        found = CONNECTORS.get(key)
        if found is None:
            raise ApiError(422, "unknown_connector", f"There is no connector called {key!r}.")
        return found

    def _target(self, base_url: str, connector: Connector) -> Target:
        try:
            return parse_target(
                base_url,
                allow_http=not self.settings.is_deployed,
                default_port=connector.default_port,
            )
        except UnsafeTargetError as exc:
            raise ApiError(422, "invalid_address", f"Address refused: {exc}") from None

    def _check_address(
        self, base_url: str | None, connector: Connector, mode: IntegrationMode
    ) -> str | None:
        needs_address = connector.health_check is HealthCheck.HTTP and mode is IntegrationMode.LIVE
        if needs_address and not base_url:
            raise ApiError(422, "address_required", f"{connector.name} needs its server address.")
        if base_url and connector.ingestion is not Ingestion.PULL:
            raise ApiError(
                422,
                "address_not_used",
                f"{connector.name} sends data in; it has no address to call.",
            )
        if base_url:
            self._target(base_url, connector)  # validated now, resolved only when probed
            return base_url.strip().rstrip("/")
        return None

    def _check_tls(self, verify_tls: bool) -> None:
        if not verify_tls and self.settings.is_deployed:
            raise ApiError(
                422, "tls_required", "TLS verification cannot be turned off in this environment."
            )

    def _seal(self, integration: Integration, credential: str, connector: Connector) -> None:
        if connector.credential in (CredentialKind.NONE, CredentialKind.INGEST_TOKEN):
            raise ApiError(
                422,
                "credential_not_used",
                f"{connector.name} does not take a stored credential.",
            )
        integration.credential_sealed = self.box.seal(
            credential, integration_id=integration.id, tenant_id=integration.tenant_id
        )
        integration.credential_fingerprint = self.box.fingerprint(credential)
        integration.credential_set_at = utcnow()

    @staticmethod
    def _wipe_credential(integration: Integration) -> None:
        integration.credential_sealed = None
        integration.credential_fingerprint = None
        integration.credential_set_at = None

    def _approvals(self) -> ApprovalService:
        return ApprovalService(db=self.db, settings=self.settings, ctx=self.ctx)

    def _request_approval(
        self,
        principal: Principal,
        action: ApprovalAction,
        integration: Integration,
        reason: str | None,
    ) -> ApprovalOut:
        approvals = self._approvals()
        request = approvals.request(
            principal,
            action,
            target_type="integration",
            target_id=integration.id,
            target_label=f"{integration.name} ({CONNECTORS[integration.connector].name})",
            payload={"status_before": integration.status.value},
            reason=reason,
        )
        return approvals.to_out(principal, request)

    # --- reading --------------------------------------------------------------------------

    @staticmethod
    def catalog() -> list[ConnectorOut]:
        return [connector_out(c) for c in CONNECTORS.values()]

    def list_all(self) -> list[IntegrationOut]:
        rows = self.db.scalars(select(Integration).order_by(Integration.name))
        return [to_out(i) for i in rows]

    def get(self, integration_id: uuid.UUID) -> IntegrationOut:
        return to_out(self._get(integration_id))

    def health_history(self, integration_id: uuid.UUID, limit: int = 50) -> list[HealthCheckOut]:
        self._get(integration_id)
        rows = self.db.scalars(
            select(IntegrationHealthCheck)
            .where(IntegrationHealthCheck.integration_id == integration_id)
            .order_by(IntegrationHealthCheck.checked_at.desc())
            .limit(limit)
        )
        return [
            HealthCheckOut(
                id=r.id,
                outcome=r.outcome,
                detail=r.detail,
                status_code=r.status_code,
                latency_ms=r.latency_ms,
                checked_at=r.checked_at,
                provenance=r.provenance,
                source_integration_id=r.source_integration_id,
            )
            for r in rows
        ]

    # --- changing -------------------------------------------------------------------------

    def create(self, principal: Principal, body: IntegrationCreate) -> IntegrationOut:
        connector = self._connector(body.connector)
        base_url = self._check_address(body.base_url, connector, body.mode)
        self._check_tls(body.verify_tls)
        if self.db.scalar(select(Integration.id).where(Integration.name == body.name)):
            raise ApiError(409, "name_in_use", "An integration with this name already exists.")
        now = utcnow()
        integration = Integration(
            id=uuid.uuid4(),
            tenant_id=principal.user.tenant_id,
            connector=connector.key,
            name=body.name,
            base_url=base_url,
            mode=body.mode,
            status=IntegrationStatus.ACTIVE,
            verify_tls=body.verify_tls,
            health=Health.UNKNOWN,
            created_by_id=principal.user.id,
            created_by_label=principal.user.email,
            created_at=now,
            updated_at=now,
        )
        if body.credential is not None:
            self._seal(integration, body.credential, connector)
        self.db.add(integration)
        self.db.flush()
        self._audit(
            AuditAction.INTEGRATION_CREATED,
            principal.user,
            integration,
            mode=integration.mode.value,
            base_url=base_url,
            fingerprint=integration.credential_fingerprint,
        )
        self.db.commit()
        return to_out(integration)

    def update(
        self, principal: Principal, integration_id: uuid.UUID, body: IntegrationUpdate
    ) -> IntegrationOut | ApprovalOut:
        integration = self._get(integration_id, lock=True)
        if integration.status is IntegrationStatus.DISCONNECTED:
            raise ApiError(409, "disconnected", "This integration is disconnected for good.")
        connector = CONNECTORS[integration.connector]
        changes = body.model_dump(exclude_unset=True, exclude={"reason"})

        new_status = changes.pop("status", None)
        if new_status is not None and new_status not in (
            IntegrationStatus.ACTIVE,
            IntegrationStatus.PAUSED,
        ):
            raise ApiError(422, "use_disconnect", "Disconnect an integration with /disconnect.")
        pausing = (
            new_status is IntegrationStatus.PAUSED
            and integration.status is IntegrationStatus.ACTIVE
        )
        if pausing and integration.mode is IntegrationMode.LIVE:
            if changes:
                raise ApiError(
                    422, "pause_alone", "Pause on its own: pausing a live tool needs approval."
                )
            return self._request_approval(
                principal, ApprovalAction.PAUSE_INTEGRATION, integration, body.reason
            )

        before: dict[str, object] = {}
        if "name" in changes and changes["name"] != integration.name:
            if self.db.scalar(select(Integration.id).where(Integration.name == changes["name"])):
                raise ApiError(409, "name_in_use", "An integration with this name already exists.")
            before["name"] = integration.name
            integration.name = changes["name"]
        if "verify_tls" in changes and changes["verify_tls"] != integration.verify_tls:
            self._check_tls(changes["verify_tls"])
            before["verify_tls"] = integration.verify_tls
            integration.verify_tls = changes["verify_tls"]
        credential_wiped = False
        if "base_url" in changes:
            new_url = self._check_address(changes["base_url"], connector, integration.mode)
            if new_url != integration.base_url:
                before["base_url"] = integration.base_url
                integration.base_url = new_url
                # Never send a credential to a server it was not issued for.
                credential_wiped = integration.credential_sealed is not None
                self._wipe_credential(integration)
                integration.health = Health.UNKNOWN
                integration.health_detail = None

        action = AuditAction.INTEGRATION_UPDATED
        if new_status is not None and new_status is not integration.status:
            before["status"] = integration.status.value
            action = (
                AuditAction.INTEGRATION_RESUMED
                if new_status is IntegrationStatus.ACTIVE
                else AuditAction.INTEGRATION_PAUSED
            )
            integration.status = new_status
        if not before:
            return to_out(integration)
        integration.updated_at = utcnow()
        self._audit(
            action,
            principal.user,
            integration,
            before={k: str(v) for k, v in before.items()},
            # Key names avoid the redaction patterns (credential, secret...) on purpose: these
            # are facts about the credential, never the credential itself.
            stored_access_wiped=credential_wiped,
        )
        self.db.commit()
        return to_out(integration)

    def set_credential(
        self, principal: Principal, integration_id: uuid.UUID, credential: str
    ) -> IntegrationOut:
        integration = self._get(integration_id, lock=True)
        if integration.status is IntegrationStatus.DISCONNECTED:
            raise ApiError(409, "disconnected", "This integration is disconnected for good.")
        replaced = integration.credential_fingerprint
        self._seal(integration, credential, CONNECTORS[integration.connector])
        integration.updated_at = utcnow()
        self._audit(
            AuditAction.INTEGRATION_CREDENTIAL_SET,
            principal.user,
            integration,
            fingerprint=integration.credential_fingerprint,
            replaced=replaced,
        )
        self.db.commit()
        return to_out(integration)

    def disconnect(
        self, principal: Principal, integration_id: uuid.UUID, reason: str | None
    ) -> IntegrationOut | ApprovalOut:
        integration = self._get(integration_id, lock=True)
        if integration.status is IntegrationStatus.DISCONNECTED:
            raise ApiError(409, "disconnected", "This integration is already disconnected.")
        if integration.mode is IntegrationMode.LIVE:
            return self._request_approval(
                principal, ApprovalAction.DISCONNECT_INTEGRATION, integration, reason
            )
        self._apply_disconnect(principal.user, integration)
        self.db.commit()
        return to_out(integration)

    def _apply_disconnect(
        self, actor: User, integration: Integration, approval: ApprovalRequest | None = None
    ) -> None:
        before = integration.status.value
        integration.status = IntegrationStatus.DISCONNECTED
        integration.disconnected_at = utcnow()
        integration.updated_at = integration.disconnected_at
        self._wipe_credential(integration)
        self._audit(
            AuditAction.INTEGRATION_DISCONNECTED,
            actor,
            integration,
            before={"status": before},
            stored_access_destroyed=True,
            approval_id=str(approval.id) if approval else None,
            requested_by=approval.requested_by_label if approval else None,
        )

    # --- health ---------------------------------------------------------------------------

    def check_health(self, principal: Principal, integration_id: uuid.UUID) -> HealthCheckOut:
        integration = self._get(integration_id)
        if integration.status is not IntegrationStatus.ACTIVE:
            raise ApiError(409, "not_active", "Only an active integration can be checked.")
        connector = CONNECTORS[integration.connector]
        if (
            integration.mode is IntegrationMode.LIVE
            and connector.health_check is not HealthCheck.HTTP
        ):
            raise ApiError(
                409,
                "health_from_data",
                f"{connector.name}'s health comes from the data it sends, not a probe.",
            )

        if integration.mode is IntegrationMode.SIMULATED:
            result = ProbeResult(ProbeOutcome.HEALTHY, "simulated: no network call was made")
            provenance, source = Provenance.SIMULATED, None
        else:
            # Read what we need, then let go of the row: the probe can take seconds.
            base_url, verify_tls = integration.base_url, integration.verify_tls
            self.db.commit()
            provenance, source = Provenance.LIVE, integration.id
            if base_url is None:  # pragma: no cover - guarded by the address rules
                raise ApiError(409, "address_required", "This integration has no address.")
            try:
                result = self.prober(
                    self._target(base_url, connector),
                    path=connector.health_path,
                    verify_tls=verify_tls,
                    timeout_seconds=self.settings.integration_probe_timeout_seconds,
                    allow_loopback=not self.settings.is_deployed,
                    egress_networks=self.settings.egress_networks(),
                )
            except UnsafeTargetError as exc:
                # The address passed validation but resolved somewhere forbidden: DNS changed,
                # or someone is probing for internal services. Recorded, and audited as denied.
                result = ProbeResult(ProbeOutcome.DOWN, f"refused: {exc}")
                integration = self._get(integration_id)
                self._audit(
                    AuditAction.INTEGRATION_PROBE_BLOCKED,
                    principal.user,
                    integration,
                    AuditResult.DENIED,
                    reason=str(exc),
                )

        check_label(provenance, source)
        integration = self._get(integration_id, lock=True)
        now = utcnow()
        record = IntegrationHealthCheck(
            id=uuid.uuid4(),
            tenant_id=integration.tenant_id,
            integration_id=integration.id,
            outcome=Health(result.outcome.value),
            detail=result.detail[:200],
            status_code=result.status_code,
            latency_ms=result.latency_ms,
            checked_by_id=principal.user.id,
            checked_at=now,
            provenance=provenance,
            source_integration_id=source,
            observed_at=now,
        )
        self.db.add(record)
        integration.health = record.outcome
        integration.health_detail = record.detail
        integration.last_checked_at = now
        self._audit(
            AuditAction.INTEGRATION_HEALTH_CHECKED,
            principal.user,
            integration,
            outcome=record.outcome.value,
            provenance=provenance.value,
        )
        self.db.commit()
        return HealthCheckOut(
            id=record.id,
            outcome=record.outcome,
            detail=record.detail,
            status_code=record.status_code,
            latency_ms=record.latency_ms,
            checked_at=record.checked_at,
            provenance=record.provenance,
            source_integration_id=record.source_integration_id,
        )

    # --- approved actions -----------------------------------------------------------------

    def approval_executors(self) -> dict[ApprovalAction, Executor]:
        return {
            ApprovalAction.PAUSE_INTEGRATION: self._execute_pause,
            ApprovalAction.DISCONNECT_INTEGRATION: self._execute_disconnect,
        }

    def _approved_target(self, request: ApprovalRequest) -> Integration:
        integration = self.db.get(Integration, request.target_id, with_for_update=True)
        if integration is None:  # pragma: no cover - integrations are never deleted
            raise ApiError(409, "target_missing", "The integration no longer exists.")
        if integration.status.value != request.payload.get("status_before"):
            raise ApiError(409, "target_changed", "The integration changed after the request.")
        return integration

    def _execute_pause(self, request: ApprovalRequest, approver: User) -> None:
        integration = self._approved_target(request)
        integration.status = IntegrationStatus.PAUSED
        integration.updated_at = utcnow()
        self._audit(
            AuditAction.INTEGRATION_PAUSED,
            approver,
            integration,
            approval_id=str(request.id),
            requested_by=request.requested_by_label,
        )

    def _execute_disconnect(self, request: ApprovalRequest, approver: User) -> None:
        self._apply_disconnect(approver, self._approved_target(request), approval=request)
