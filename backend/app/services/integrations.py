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
    simulated one (which makes no network call at all);
  * a stored login is sent only to a server that is trusted: its certificate verified by a CA, or
    pinned by an engineer after comparing fingerprints (ADR-0009). Pinning checks the server
    presents that certificate now; changing the address forgets the pin with the credential;
  * a sync (Wazuh agents into Assets) holds no database lock while it talks to the tool, writes
    everything it learned in one transaction, never deletes an asset, and is audited with counts.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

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
from app.integrations.gmp import GmpClient, GmpConnection, GmpError, NetworkSnapshot, describe
from app.integrations.probe import (
    ProbeOutcome,
    ProbeResult,
    Target,
    UnsafeTargetError,
    parse_target,
)
from app.integrations.probe import probe as run_probe
from app.integrations.safe_http import (
    Certificate,
    SafeSession,
    Tls,
    TransportError,
    display_pin,
    fetch_certificate,
    normalise_pin,
)
from app.integrations.simulated import (
    simulated_greenbone_snapshot,
    simulated_wazuh_agents,
    simulated_wazuh_alerts,
    simulated_wazuh_vulnerabilities,
)
from app.integrations.wazuh import WazuhAgent, WazuhClient, WazuhError, split_login
from app.integrations.wazuh_indexer import (
    VULN_INDEX,
    VULN_INDEX_PATTERN,
    Cursor,
    IndexerClient,
    VulnerabilitySnapshot,
    WazuhAlert,
)
from app.models.approval import ApprovalRequest
from app.models.asset import Asset
from app.models.audit import AuditResult
from app.models.detection import Detection, severity_for_wazuh_level
from app.models.integration import (
    Health,
    Integration,
    IntegrationHealthCheck,
    IntegrationMode,
    IntegrationStatus,
)
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas.approvals import ApprovalOut
from app.schemas.integrations import (
    CertificateOut,
    ConnectorOut,
    HealthCheckOut,
    IntegrationCreate,
    IntegrationOut,
    IntegrationUpdate,
    SyncOut,
    VulnerabilitySyncOut,
)
from app.security.secrets import SecretBox
from app.services import audit, deadlines
from app.services.approvals import ApprovalAction, ApprovalService, Executor
from app.services.audit import AuditAction, RequestContext
from app.services.findings import apply_snapshot
from app.services.network_findings import apply_network_snapshot, assets_by_ip

Prober = Callable[..., ProbeResult]
# Who did it: a signed-in user, or the scheduler (app/worker.py) by name.
Actor = User | str
SCHEDULER = "scheduler"
CertificateFetcher = Callable[..., Certificate]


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
        authenticated_health=c.authenticated_health,
        syncs_assets=c.syncs_assets,
        syncs_alerts=c.syncs_alerts,
        syncs_vulnerabilities=c.syncs_vulnerabilities,
        syncs_scan_results=c.syncs_scan_results,
    )


def data_provenance(integration: Integration, connector: Connector) -> Provenance:
    if integration.mode is IntegrationMode.SIMULATED:
        return Provenance.SIMULATED
    return Provenance.IMPORTED if connector.ingestion is Ingestion.IMPORT else Provenance.LIVE


def tls_policy(integration: Integration) -> Tls:
    return Tls(verify=integration.verify_tls, pin_sha256=integration.tls_pin_sha256)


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
        tls_pin=display_pin(integration.tls_pin_sha256) if integration.tls_pin_sha256 else None,
        tls_pinned_at=integration.tls_pinned_at,
        tls_trusted=tls_policy(integration).trusted,
        credential_set=integration.credential_sealed is not None,
        credential_fingerprint=integration.credential_fingerprint,
        credential_set_at=integration.credential_set_at,
        scan_login_set=integration.scan_credential_sealed is not None,
        scan_login_set_at=integration.scan_credential_set_at,
        health=integration.health,
        health_detail=integration.health_detail,
        last_checked_at=integration.last_checked_at,
        last_synced_at=integration.last_synced_at,
        sync_detail=integration.sync_detail,
        vulnerability_index=(
            integration.vulnerability_index or VULN_INDEX if c.syncs_vulnerabilities else None
        ),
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
        certificate_fetcher: CertificateFetcher = fetch_certificate,
    ) -> None:
        self.db = db
        self.settings = settings
        self.ctx = ctx
        self.box = box
        self.prober = prober
        self.certificate_fetcher = certificate_fetcher

    # --- helpers --------------------------------------------------------------------------

    def _audit(
        self,
        action: AuditAction,
        actor: Actor,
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

    @staticmethod
    def _check_vulnerability_index(index: str | None, connector: Connector) -> str | None:
        """The index to store: None for Wazuh's own, or a name VULN_INDEX_PATTERN allows."""
        if index is None or index == VULN_INDEX:
            return None
        if not connector.syncs_vulnerabilities:
            raise ApiError(
                422,
                "no_vulnerabilities",
                f"{connector.name} does not sync vulnerabilities: it takes no vulnerability index.",
            )
        if not VULN_INDEX_PATTERN.fullmatch(index):
            raise ApiError(
                422,
                "vulnerability_index_refused",
                "The vulnerability index must be one name or one trailing * under "
                "wazuh-states-vulnerabilities- or palisade-fixture-: lower case letters, digits, "
                "dots, dashes and underscores.",
            )
        return index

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
        if connector.credential is CredentialKind.USERNAME_PASSWORD:
            try:
                split_login(credential)
            except ValueError:
                raise ApiError(
                    422,
                    "invalid_credential_format",
                    f"{connector.name} takes a username and a password (username:password).",
                ) from None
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
        # The scan-only login goes with it (ADR-0023): it belongs to the same server.
        integration.scan_credential_sealed = None
        integration.scan_credential_fingerprint = None
        integration.scan_credential_set_at = None

    def _net(self, *, signed_in: bool = False) -> dict[str, object]:
        """The outbound-connection rules every call to a tool follows."""
        timeout = (
            self.settings.integration_api_timeout_seconds
            if signed_in
            else self.settings.integration_probe_timeout_seconds
        )
        return {
            "timeout_seconds": timeout,
            "allow_loopback": not self.settings.is_deployed,
            "egress_networks": self.settings.egress_networks(),
        }

    def _blocked(self, actor: Actor, integration_id: uuid.UUID, exc: UnsafeTargetError) -> None:
        """An address that passed validation resolved somewhere forbidden: audited, denied."""
        self._audit(
            AuditAction.INTEGRATION_PROBE_BLOCKED,
            actor,
            self._get(integration_id),
            AuditResult.DENIED,
            reason=str(exc),
        )
        self.db.commit()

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
        vulnerability_index = self._check_vulnerability_index(body.vulnerability_index, connector)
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
            vulnerability_index=vulnerability_index,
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
            vulnerability_index=vulnerability_index,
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
                # A pin vouches for one server's certificate; a new address is a new server.
                if integration.tls_pin_sha256 is not None:
                    before["tls_pin"] = integration.tls_pin_sha256
                integration.tls_pin_sha256 = None
                integration.tls_pinned_at = None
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
        return self.run_health_check(principal.user, integration_id)

    def run_health_check(self, actor: Actor, integration_id: uuid.UUID) -> HealthCheckOut:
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
            provenance, source = Provenance.LIVE, integration.id
            if integration.base_url is None:  # pragma: no cover - guarded by the address rules
                raise ApiError(409, "address_required", "This integration has no address.")
            target = self._target(integration.base_url, connector)
            tls = tls_policy(integration)
            login = self._login_if_usable(integration, connector, tls)
            tenant = self._tenant_slug(integration)
            # Read what we need, then let go of the row: talking to the tool can take seconds.
            self.db.commit()
            try:
                if connector.syncs_scan_results:
                    result = self._gmp_check(target, tls, login)
                    if login is None and result.outcome is ProbeOutcome.HEALTHY:
                        result = ProbeResult(
                            result.outcome,
                            f"{result.detail} (reachable only: {self._why_unsigned(integration)})",
                            result.status_code,
                            result.latency_ms,
                        )
                elif login is not None:
                    result = self._signed_in_check(connector, target, tls, login, tenant)
                else:
                    result = self.prober(
                        target,
                        path=connector.health_path,
                        verify_tls=tls.verify,
                        **self._net(),
                    )
                    if connector.authenticated_health and result.outcome is ProbeOutcome.HEALTHY:
                        result = ProbeResult(
                            result.outcome,
                            f"{result.detail} (reachable only: {self._why_unsigned(integration)})",
                            result.status_code,
                            result.latency_ms,
                        )
            except UnsafeTargetError as exc:
                result = ProbeResult(ProbeOutcome.DOWN, f"refused: {exc}")
                self._blocked(actor, integration_id, exc)
            if result.detail == "TLS verification failed" and tls.pin_sha256 is None:
                result = ProbeResult(
                    result.outcome,
                    "TLS verification failed: if the server uses its own certificate, "
                    "read it and pin it",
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
            checked_by_id=actor.id if isinstance(actor, User) else None,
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
            actor,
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

    def _login_if_usable(
        self, integration: Integration, connector: Connector, tls: Tls
    ) -> str | None:
        """The stored login, if this connector signs in and the server is trusted with it."""
        if not connector.authenticated_health or integration.credential_sealed is None:
            return None
        if not tls.trusted or not (integration.base_url or "").startswith("https://"):
            return None
        return self.box.open(
            integration.credential_sealed,
            integration_id=integration.id,
            tenant_id=integration.tenant_id,
        )

    @staticmethod
    def _why_unsigned(integration: Integration) -> str:
        if integration.credential_sealed is None:
            return "no login stored"
        if not (integration.base_url or "").startswith("https://"):
            return "a login is only sent over https"
        return "pin the server's certificate to sign in"

    def _tenant_slug(self, integration: Integration) -> str:
        slug = self.db.scalar(select(Tenant.slug).where(Tenant.id == integration.tenant_id))
        if slug is None:  # pragma: no cover - the foreign key guarantees the tenant
            raise ApiError(409, "tenant_missing", "This integration's tenant no longer exists.")
        return slug

    def _signed_in_check(
        self, connector: Connector, target: Target, tls: Tls, login: str, tenant: str
    ) -> ProbeResult:
        started = utcnow()
        try:
            with SafeSession(target, tls=tls, **self._net(signed_in=True)) as session:  # type: ignore[arg-type]
                if connector.key == "wazuh_indexer":
                    indexer = IndexerClient(session, login)
                    since = utcnow() - timedelta(hours=24)
                    count = indexer.count_since(
                        since,
                        min_level=self.settings.alert_min_level,
                        tenant=tenant,
                    )
                    detail = (
                        f"signed in as {indexer.username}: {count} alerts of level "
                        f"{self.settings.alert_min_level}+ in the last 24 hours"
                    )
                else:
                    client = WazuhClient(session, login)
                    info = client.info()
                    summary = client.agent_summary()
                    detail = (
                        f"signed in as {client.username}: Wazuh {info.version} on "
                        f"{info.hostname}, {summary.active} of {summary.total} agents active "
                        "(plus the manager)"
                    )
        except TransportError as exc:
            # WazuhError (it answered, but refused or misbehaved) is a degraded tool; a
            # transport failure (refused, timed out, wrong certificate) is a down one.
            outcome = ProbeOutcome.DEGRADED if isinstance(exc, WazuhError) else ProbeOutcome.DOWN
            return ProbeResult(outcome, str(exc))
        latency = int((utcnow() - started).total_seconds() * 1000)
        return ProbeResult(ProbeOutcome.HEALTHY, detail[:200], 200, latency)

    def _gmp_check(self, target: Target, tls: Tls, login: str | None) -> ProbeResult:
        """Greenbone speaks GMP, not HTTP. Without a usable login, a reachability check that
        sends none (get_version); with one, the observer signs in and counts its scan tasks."""
        started = utcnow()
        try:
            with GmpConnection(
                target,
                tls=tls,
                require_trust=login is not None,
                **self._net(signed_in=login is not None),  # type: ignore[arg-type]
            ) as connection:
                client = GmpClient(connection, login)
                version = client.version()
                if login is None:
                    detail = f"Greenbone answers GMP {version}"
                else:
                    tasks = client.tasks()
                    finished = sum(1 for t in tasks if t.last_report_id is not None)
                    detail = (
                        f"signed in as {client.username}: GMP {version}, {len(tasks)} scan "
                        f"tasks visible, {finished} with a finished report"
                    )
        except TransportError as exc:
            outcome = ProbeOutcome.DEGRADED if isinstance(exc, GmpError) else ProbeOutcome.DOWN
            return ProbeResult(outcome, str(exc))
        latency = int((utcnow() - started).total_seconds() * 1000)
        return ProbeResult(ProbeOutcome.HEALTHY, detail[:200], None, latency)

    # --- certificates ---------------------------------------------------------------------

    def _https_target(self, integration: Integration) -> Target:
        connector = CONNECTORS[integration.connector]
        if not integration.base_url or not integration.base_url.startswith("https://"):
            raise ApiError(409, "not_https", "Only an https address has a certificate to pin.")
        if integration.mode is not IntegrationMode.LIVE:
            raise ApiError(409, "simulated", "A simulated integration has no server to trust.")
        return self._target(integration.base_url, connector)

    def _fetch(self, principal: Principal, integration: Integration) -> Certificate:
        target = self._https_target(integration)
        integration_id = integration.id
        self.db.commit()  # no lock held during the handshake
        try:
            return self.certificate_fetcher(target, **self._net())
        except UnsafeTargetError as exc:
            self._blocked(principal.user, integration_id, exc)
            raise ApiError(422, "invalid_address", f"Address refused: {exc}") from None
        except TransportError as exc:
            raise ApiError(
                502, "tool_unreachable", f"Could not read the certificate: {exc}."
            ) from None

    def inspect_certificate(
        self, principal: Principal, integration_id: uuid.UUID
    ) -> CertificateOut:
        integration = self._get(integration_id)
        pinned = integration.tls_pin_sha256
        cert = self._fetch(principal, integration)
        return CertificateOut(
            sha256=display_pin(cert.sha256),
            subject=cert.subject,
            issuer=cert.issuer,
            self_signed=cert.self_signed,
            not_before=cert.not_before,
            not_after=cert.not_after,
            dns_names=list(cert.dns_names),
            key=cert.key,
            matches_pin=None if pinned is None else cert.sha256 == pinned,
        )

    def pin_certificate(
        self, principal: Principal, integration_id: uuid.UUID, sha256: str
    ) -> IntegrationOut:
        try:
            wanted = normalise_pin(sha256)
        except ValueError as exc:
            raise ApiError(422, "invalid_fingerprint", f"{str(exc).capitalize()}.") from None
        integration = self._get(integration_id)
        if integration.status is IntegrationStatus.DISCONNECTED:
            raise ApiError(409, "disconnected", "This integration is disconnected for good.")
        # Pin only what the server presents now: a typo, or a server that changed since the
        # engineer looked, is refused rather than locking the integration out.
        presented = self._fetch(principal, integration)
        if presented.sha256 != wanted:
            raise ApiError(
                409,
                "fingerprint_mismatch",
                "The server is not presenting that certificate. Check the fingerprint again.",
            )
        integration = self._get(integration_id, lock=True)
        previous = integration.tls_pin_sha256
        integration.tls_pin_sha256 = wanted
        integration.tls_pinned_at = utcnow()
        integration.updated_at = integration.tls_pinned_at
        self._audit(
            AuditAction.INTEGRATION_TLS_PINNED,
            principal.user,
            integration,
            sha256=display_pin(wanted),
            replaced=display_pin(previous) if previous else None,
            subject=presented.subject,
            not_after=presented.not_after.isoformat(),
        )
        self.db.commit()
        return to_out(integration)

    def unpin_certificate(self, principal: Principal, integration_id: uuid.UUID) -> IntegrationOut:
        integration = self._get(integration_id, lock=True)
        if integration.tls_pin_sha256 is None:
            return to_out(integration)
        previous = integration.tls_pin_sha256
        integration.tls_pin_sha256 = None
        integration.tls_pinned_at = None
        integration.updated_at = utcnow()
        self._audit(
            AuditAction.INTEGRATION_TLS_UNPINNED,
            principal.user,
            integration,
            sha256=display_pin(previous),
        )
        self.db.commit()
        return to_out(integration)

    # --- syncing: assets and alerts -------------------------------------------------------

    def sync_assets(self, principal: Principal, integration_id: uuid.UUID) -> SyncOut:
        """Kept for the route's name: syncs whatever the connector syncs."""
        return self.sync(principal.user, integration_id)

    def sync(self, actor: Actor, integration_id: uuid.UUID, *, scheduled: bool = False) -> SyncOut:
        """Pull what this integration provides: hosts into Assets, or alerts into Detections.

        A scheduled run (app/worker.py) is audited only when it changed something or failed, so
        the audit log records events, not a heartbeat every few minutes.
        """
        integration = self._get(integration_id)
        connector = CONNECTORS[integration.connector]
        if not (connector.syncs_assets or connector.syncs_alerts or connector.syncs_scan_results):
            raise ApiError(409, "sync_not_supported", f"{connector.name} has nothing to sync.")
        if integration.status is not IntegrationStatus.ACTIVE:
            raise ApiError(409, "not_active", "Only an active integration can be synced.")

        if integration.mode is IntegrationMode.SIMULATED:
            provenance, source = Provenance.SIMULATED, None
            if connector.syncs_scan_results:
                return self._apply_scan(
                    actor,
                    integration_id,
                    simulated_greenbone_snapshot(utcnow()),
                    provenance,
                    source,
                    scheduled,
                )
            if connector.syncs_alerts:
                alerts, cursor = simulated_wazuh_alerts(
                    utcnow(), Cursor.decode(integration.alert_cursor)
                )
                out = self._apply_alerts(
                    actor, integration_id, alerts, cursor, provenance, source, scheduled
                )
                if connector.syncs_vulnerabilities:
                    return self._apply_vulnerabilities(
                        actor,
                        integration_id,
                        out,
                        simulated_wazuh_vulnerabilities(utcnow()),
                        provenance,
                        source,
                        scheduled,
                    )
                return out
            return self._apply_sync(
                actor,
                integration_id,
                simulated_wazuh_agents(utcnow()),
                provenance,
                source,
                scheduled,
            )

        provenance, source = Provenance.LIVE, integration.id
        tls = tls_policy(integration)
        login = self._login_if_usable(integration, connector, tls)
        if login is None:
            raise ApiError(
                409,
                "cannot_sign_in",
                f"Cannot sign in to {integration.name}: {self._why_unsigned(integration)}.",
            )
        target = self._target(integration.base_url or "", connector)
        if connector.syncs_scan_results:
            self.db.commit()  # no lock held while the scanner answers
            return self._sync_scan(actor, integration_id, target, tls, login, scheduled)
        snapshot: VulnerabilitySnapshot | None = None
        cursor = Cursor.decode(integration.alert_cursor)
        tenant = self._tenant_slug(integration)
        vulnerability_index = integration.vulnerability_index or VULN_INDEX
        self.db.commit()  # no lock held while the tool answers
        try:
            with SafeSession(target, tls=tls, **self._net(signed_in=True)) as session:  # type: ignore[arg-type]
                if connector.syncs_alerts:
                    indexer = IndexerClient(session, login)
                    alerts, cursor = indexer.alerts_after(
                        since=utcnow() - timedelta(hours=self.settings.alert_first_sync_hours),
                        cursor=cursor,
                        min_level=self.settings.alert_min_level,
                        limit=self.settings.alert_sync_max_per_run,
                        tenant=tenant,
                    )
                    snapshot = (
                        self._read_vulnerabilities(indexer, vulnerability_index)
                        if connector.syncs_vulnerabilities
                        else None
                    )
                else:
                    agents = WazuhClient(session, login).agents()
        except UnsafeTargetError as exc:
            self._blocked(actor, integration_id, exc)
            raise ApiError(422, "invalid_address", f"Address refused: {exc}") from None
        except TransportError as exc:
            self._sync_failed(actor, integration_id, str(exc), scheduled=scheduled)
            raise ApiError(502, "sync_failed", f"The sync failed: {exc}.") from None
        check_label(provenance, source)
        if connector.syncs_alerts:
            out = self._apply_alerts(
                actor, integration_id, alerts, cursor, provenance, source, scheduled
            )
            if snapshot is not None:
                return self._apply_vulnerabilities(
                    actor, integration_id, out, snapshot, provenance, source, scheduled
                )
            return out
        return self._apply_sync(actor, integration_id, agents, provenance, source, scheduled)

    def _sync_scan(
        self,
        actor: Actor,
        integration_id: uuid.UUID,
        target: Target,
        tls: Tls,
        login: str,
        scheduled: bool,
    ) -> SyncOut:
        try:
            with GmpConnection(target, tls=tls, **self._net(signed_in=True)) as connection:  # type: ignore[arg-type]
                scan = GmpClient(connection, login).snapshot(
                    limit=self.settings.vulnerability_sync_max
                )
        except UnsafeTargetError as exc:
            self._blocked(actor, integration_id, exc)
            raise ApiError(422, "invalid_address", f"Address refused: {exc}") from None
        except TransportError as exc:
            self._sync_failed(actor, integration_id, str(exc), scheduled=scheduled)
            raise ApiError(502, "sync_failed", f"The sync failed: {exc}.") from None
        provenance, source = Provenance.LIVE, integration_id
        check_label(provenance, source)
        return self._apply_scan(actor, integration_id, scan, provenance, source, scheduled)

    def _apply_scan(
        self,
        actor: Actor,
        integration_id: uuid.UUID,
        scan: NetworkSnapshot,
        provenance: Provenance,
        source: uuid.UUID | None,
        scheduled: bool = False,
    ) -> SyncOut:
        """A scan's findings in, with deadlines for the new ones; audited when anything changed
        (or every time a person asked for it)."""
        integration = self._get(integration_id, lock=True)
        tally = apply_network_snapshot(
            self.db, integration, scan, provenance, source, assets_by_ip(self.db)
        )
        if tally.opened or tally.reopened:
            deadlines.recompute(self.db)
        now = utcnow()
        detail = f"{describe(scan)}; {tally.detail()}"
        integration.last_synced_at = now
        integration.sync_detail = detail[:500]
        if not scheduled or tally.changed:
            self._audit(
                AuditAction.INTEGRATION_SYNCED,
                actor,
                integration,
                kind="scan",
                provenance=provenance.value,
                tasks=scan.tasks,
                reports=scan.reports,
                hosts_scanned=len(scan.scanned_hosts),
                without_cve=scan.without_cve,
                total=tally.total,
                opened=tally.opened,
                reopened=tally.reopened,
                resolved=tally.resolved,
                open_now=tally.open_now,
                complete=tally.complete,
                opened_by_severity=dict(sorted(tally.opened_by_severity.items())),
            )
        self.db.commit()
        return SyncOut(
            kind="scan",
            provenance=provenance,
            total=tally.total,
            created=tally.opened,
            updated=0,
            unchanged=tally.total - tally.opened - tally.reopened,
            removed=tally.resolved,
            restored=tally.reopened,
            synced_at=now,
            detail=detail,
            vulnerabilities=VulnerabilitySyncOut(
                total=tally.total,
                opened=tally.opened,
                reopened=tally.reopened,
                resolved=tally.resolved,
                open_now=tally.open_now,
                complete=tally.complete,
                detail=tally.detail(),
            ),
        )

    def _sync_failed(
        self, actor: Actor, integration_id: uuid.UUID, reason: str, *, scheduled: bool = False
    ) -> None:
        integration = self._get(integration_id, lock=True)
        detail = f"failed: {reason}"[:200]
        # The scheduler records a failure when it starts or changes, not again every run.
        repeat = scheduled and integration.sync_detail == detail
        integration.sync_detail = detail
        if not repeat:
            self._audit(
                AuditAction.INTEGRATION_SYNCED,
                actor,
                integration,
                AuditResult.FAILURE,
                reason=reason,
            )
        self.db.commit()

    def _apply_sync(
        self,
        actor: Actor,
        integration_id: uuid.UUID,
        agents: list[WazuhAgent],
        provenance: Provenance,
        source: uuid.UUID | None,
        scheduled: bool = False,
    ) -> SyncOut:
        # The row lock serialises concurrent syncs of one integration.
        integration = self._get(integration_id, lock=True)
        now = utcnow()
        existing = {
            a.source_ref: a
            for a in self.db.scalars(select(Asset).where(Asset.integration_id == integration.id))
        }
        tally = _Tally()
        seen: set[str] = set()
        for agent in agents:
            seen.add(agent.agent_id)
            observed = _observed(agent)
            row = existing.get(agent.agent_id)
            if row is None:
                self.db.add(
                    Asset(
                        id=uuid.uuid4(),
                        tenant_id=integration.tenant_id,
                        integration_id=integration.id,
                        first_synced_at=now,
                        last_synced_at=now,
                        observed_at=now,
                        provenance=provenance,
                        source_integration_id=source,
                        source_ref=agent.agent_id,
                        **observed,
                    )
                )
                tally.created += 1
                continue
            changed = any(getattr(row, k) != v for k, v in observed.items())
            for key, value in observed.items():
                setattr(row, key, value)
            row.last_synced_at = now
            row.observed_at = now
            if row.removed_at is not None:
                row.removed_at = None
                tally.restored += 1
            elif changed:
                tally.updated += 1
            else:
                tally.unchanged += 1
        for ref, row in existing.items():
            if ref not in seen and row.removed_at is None:
                row.removed_at = now
                row.last_synced_at = now
                tally.removed += 1

        detail = (
            f"{len(agents)} hosts: {tally.created} new, {tally.updated} changed, "
            f"{tally.removed} removed, {tally.restored} back"
        )
        integration.last_synced_at = now
        integration.sync_detail = detail
        if not scheduled or tally.changed:
            self._audit(
                AuditAction.INTEGRATION_SYNCED,
                actor,
                integration,
                kind="assets",
                provenance=provenance.value,
                total=len(agents),
                created=tally.created,
                updated=tally.updated,
                removed=tally.removed,
                restored=tally.restored,
            )
        self.db.commit()
        return SyncOut(
            kind="assets",
            provenance=provenance,
            total=len(agents),
            created=tally.created,
            updated=tally.updated,
            unchanged=tally.unchanged,
            removed=tally.removed,
            restored=tally.restored,
            synced_at=now,
            detail=detail,
        )

    def _wazuh_assets_by_agent(self) -> dict[str, uuid.UUID]:
        """The tenant's Wazuh assets by agent ID, present ones first, newest sync winning."""
        rows = self.db.execute(
            select(Asset.source_ref, Asset.id)
            .join(Integration, Integration.id == Asset.integration_id)
            .where(Integration.connector == "wazuh")
            .order_by(Asset.removed_at.is_(None), Asset.last_synced_at)
        ).all()
        return {ref: asset_id for ref, asset_id in rows if ref}

    def _apply_alerts(
        self,
        actor: Actor,
        integration_id: uuid.UUID,
        alerts: list[WazuhAlert],
        cursor: Cursor | None,
        provenance: Provenance,
        source: uuid.UUID | None,
        scheduled: bool = False,
    ) -> SyncOut:
        integration = self._get(integration_id, lock=True)
        now = utcnow()
        refs = [a.alert_id for a in alerts]
        known: set[str] = set()
        for chunk in range(0, len(refs), 1000):
            known.update(
                r
                for r in self.db.scalars(
                    select(Detection.source_ref).where(
                        Detection.integration_id == integration.id,
                        Detection.source_ref.in_(refs[chunk : chunk + 1000]),
                    )
                )
                if r
            )
        assets = self._wazuh_assets_by_agent()
        created = 0
        by_severity: dict[str, int] = {}
        for alert in alerts:
            if alert.alert_id in known:
                continue
            known.add(alert.alert_id)
            severity = severity_for_wazuh_level(alert.rule_level)
            self.db.add(
                Detection(
                    id=uuid.uuid4(),
                    tenant_id=integration.tenant_id,
                    integration_id=integration.id,
                    detected_at=alert.detected_at,
                    severity=severity,
                    rule_id=alert.rule_id,
                    rule_level=alert.rule_level,
                    title=alert.title,
                    rule_groups=list(alert.rule_groups),
                    mitre_techniques=list(alert.mitre_techniques),
                    mitre_tactics=list(alert.mitre_tactics),
                    agent_id=alert.agent_id,
                    host_name=alert.agent_name,
                    host_ip=alert.agent_ip,
                    asset_id=assets.get(alert.agent_id or ""),
                    location=alert.location,
                    full_log=alert.full_log,
                    provenance=provenance,
                    source_integration_id=source,
                    source_ref=alert.alert_id,
                    observed_at=now,
                )
            )
            created += 1
            by_severity[severity.value] = by_severity.get(severity.value, 0) + 1
        if cursor is not None:
            integration.alert_cursor = cursor.encode()
        severe = by_severity.get("critical", 0) + by_severity.get("high", 0)
        detail = f"{len(alerts)} alerts: {created} new ({severe} critical or high)"
        integration.last_synced_at = now
        integration.sync_detail = detail
        if not scheduled or created:
            self._audit(
                AuditAction.INTEGRATION_SYNCED,
                actor,
                integration,
                kind="alerts",
                provenance=provenance.value,
                total=len(alerts),
                created=created,
                new_by_severity=dict(sorted(by_severity.items())),
            )
        self.db.commit()
        return SyncOut(
            kind="alerts",
            provenance=provenance,
            total=len(alerts),
            created=created,
            updated=0,
            unchanged=len(alerts) - created,
            removed=0,
            restored=0,
            synced_at=now,
            detail=detail,
        )

    def _read_vulnerabilities(self, indexer: IndexerClient, index: str) -> VulnerabilitySnapshot:
        """The vulnerability snapshot, or an incomplete one saying why it could not be read:
        a failed read must not fail the alerts already read with it, and resolves nothing."""
        try:
            return indexer.vulnerability_snapshot(
                limit=self.settings.vulnerability_sync_max, index=index
            )
        except (WazuhError, TransportError) as exc:
            return VulnerabilitySnapshot([], frozenset(), complete=False, reason=str(exc)[:150])

    def _apply_vulnerabilities(
        self,
        actor: Actor,
        integration_id: uuid.UUID,
        out: SyncOut,
        snapshot: VulnerabilitySnapshot,
        provenance: Provenance,
        source: uuid.UUID | None,
        scheduled: bool = False,
    ) -> SyncOut:
        integration = self._get(integration_id, lock=True)
        tally = apply_snapshot(
            self.db, integration, snapshot, provenance, source, self._wazuh_assets_by_agent()
        )
        if tally.opened or tally.reopened:
            # New and reopened findings get their BOD 26-04 deadline now (ADR-0013); the rest
            # change only when an input does (the daily intelligence refresh, an exposure).
            deadlines.recompute(self.db)
        detail = tally.detail()
        integration.sync_detail = f"{out.detail}; {detail}"[:500]
        # A scheduled run is audited when it changed something; an incomplete read is recorded
        # when it starts (the sync detail shows it every run), not again every few minutes.
        if not scheduled or tally.changed:
            self._audit(
                AuditAction.INTEGRATION_SYNCED,
                actor,
                integration,
                kind="vulnerabilities",
                provenance=provenance.value,
                total=tally.total,
                opened=tally.opened,
                reopened=tally.reopened,
                resolved=tally.resolved,
                open_now=tally.open_now,
                complete=tally.complete,
                opened_by_severity=dict(sorted(tally.opened_by_severity.items())),
            )
        self.db.commit()
        return out.model_copy(
            update={
                "detail": f"{out.detail}; {detail}",
                "vulnerabilities": VulnerabilitySyncOut(
                    total=tally.total,
                    opened=tally.opened,
                    reopened=tally.reopened,
                    resolved=tally.resolved,
                    open_now=tally.open_now,
                    complete=tally.complete,
                    detail=detail,
                ),
            }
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


@dataclass
class _Tally:
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    removed: int = 0
    restored: int = 0

    @property
    def changed(self) -> bool:
        return bool(self.created or self.updated or self.removed or self.restored)


def _observed(agent: WazuhAgent) -> dict[str, object]:
    """The asset columns a sync sets from what the tool reported."""
    observed: dict[str, object] = {
        "hostname": agent.name,
        "ip_address": agent.ip,
        "os_name": agent.os_name,
        "os_version": agent.os_version,
        "os_platform": agent.os_platform,
        "agent_status": agent.status,
        "agent_version": agent.agent_version,
        "groups": list(agent.groups),
        "registered_at": agent.registered_at,
        "last_seen_at": agent.last_seen_at,
    }
    return observed
