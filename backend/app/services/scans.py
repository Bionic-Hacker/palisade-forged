"""Scans under approval (ADR-0023).

People propose scopes (approved by a second person), retire them, and queue scans inside them.
The worker does the rest, in ``tick``: it queues each scope's regular scans, starts queued scans
when their scope's hours open, and follows running ones until Greenbone finishes or they have to
stop. Only the worker talks to Greenbone to scan, with the scan-only login it alone can open.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.authz import Principal
from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import ApiError
from app.core.scans import Hours, ScopeError, address_count, check_scope, check_targets
from app.integrations.catalog import CONNECTORS
from app.integrations.gmp import GmpConnection, GmpScanner
from app.integrations.probe import UnsafeTargetError, parse_target
from app.integrations.safe_http import TransportError
from app.integrations.wazuh import split_login
from app.models.approval import ApprovalRequest
from app.models.audit import AuditResult
from app.models.integration import Integration, IntegrationMode, IntegrationStatus
from app.models.scan import Network, RunStatus, ScanRun, ScanScope, ScopeStatus
from app.models.user import User
from app.schemas.approvals import ApprovalOut
from app.schemas.scans import RunIn, RunOut, ScanOverview, ScopeIn, ScopeOut
from app.security.secrets import CredentialError, ScanBox, SecretBox
from app.services import audit
from app.services.approvals import ApprovalAction, ApprovalService, Executor
from app.services.audit import AuditAction, RequestContext
from app.services.integrations import SCHEDULER, tls_policy

Actor = User | str
SCANNER_CONNECTOR = "openvas"


def scope_not_found() -> ApiError:
    return ApiError(404, "not_found", "Scan scope not found")


def run_not_found() -> ApiError:
    return ApiError(404, "not_found", "Scan not found")


def _hours(scope: ScanScope) -> Hours:
    return Hours(scope.days, scope.start_minute, scope.end_minute, scope.timezone)


def _strs(nets: Sequence[Network]) -> list[str]:
    return [str(n) for n in nets]


def _nets(values: Sequence[Any]) -> list[Network]:
    return [n if not isinstance(n, str) else ipaddress.ip_network(n) for n in values]


@dataclass
class TickResult:
    queued: int = 0
    started: int = 0
    finished: int = 0
    stopped: int = 0
    failed: int = 0
    waiting: list[str] = field(default_factory=list)


class ScanService:
    def __init__(self, *, db: Session, settings: Settings, ctx: RequestContext) -> None:
        self.db = db
        self.settings = settings
        self.ctx = ctx

    # --- helpers --------------------------------------------------------------------------

    def _audit(
        self,
        action: AuditAction,
        actor: Actor,
        resource_type: str,
        resource_id: uuid.UUID,
        result: AuditResult = AuditResult.SUCCESS,
        **details: object,
    ) -> None:
        audit.record(
            self.db,
            action=action,
            result=result,
            actor=actor,
            ctx=self.ctx,
            resource_type=resource_type,
            resource_id=str(resource_id),
            details=details,
        )

    def _scanner_integration(self, integration_id: uuid.UUID) -> Integration:
        integration = self.db.get(Integration, integration_id)
        if integration is None or integration.connector != SCANNER_CONNECTOR:
            raise ApiError(404, "not_found", "Greenbone integration not found")
        if integration.status is not IntegrationStatus.ACTIVE:
            raise ApiError(409, "not_active", f"{integration.name} is not active.")
        return integration

    def _scope(self, scope_id: uuid.UUID, *, lock: bool = False) -> ScanScope:
        scope = self.db.get(ScanScope, scope_id, with_for_update=lock)
        if scope is None:
            raise scope_not_found()
        return scope

    def _check(self, body: dict[str, Any]) -> tuple[list[Network], list[Network], Hours]:
        try:
            nets, excl = check_scope(
                body["networks"], body["excluded"], allow_public=self.settings.scan_allow_public
            )
            hours = Hours(body["days"], body["start_minute"], body["end_minute"], body["timezone"])
        except ScopeError as exc:
            raise ApiError(422, "invalid_scope", str(exc)) from None
        return nets, excl, hours

    def _busy(self, scope_id: uuid.UUID) -> bool:
        """Is a scan in this scope queued or running?"""
        return (
            self.db.scalar(
                select(ScanRun.id)
                .where(ScanRun.scope_id == scope_id, ScanRun.status.in_(_OPEN_RUNS))
                .limit(1)
            )
            is not None
        )

    def scope_out(
        self,
        scope: ScanScope,
        names: dict[uuid.UUID, Integration],
        busy: set[uuid.UUID] | None = None,
    ) -> ScopeOut:
        hours = _hours(scope)
        now = utcnow()
        integration = names.get(scope.integration_id)
        active = scope.status is ScopeStatus.ACTIVE
        return ScopeOut(
            id=scope.id,
            integration_id=scope.integration_id,
            integration_name=integration.name if integration else "",
            simulated=bool(integration and integration.mode is IntegrationMode.SIMULATED),
            name=scope.name,
            networks=_strs(_nets(scope.networks)),
            excluded=_strs(_nets(scope.excluded)),
            addresses=address_count(_nets(scope.networks)),
            days=scope.days,
            start_minute=scope.start_minute,
            end_minute=scope.end_minute,
            timezone=scope.timezone,
            hours=hours.describe(),
            open_now=active and hours.is_open(now),
            next_open=hours.next_open(now) if active else None,
            cadence_days=scope.cadence_days,
            next_run_at=scope.next_run_at if active else None,
            status=scope.status,
            busy=active and (scope.id in busy if busy is not None else self._busy(scope.id)),
            proposed_by=scope.proposed_by_label,
            approved_by=scope.approved_by_label,
            created_at=scope.created_at,
            replaces_id=scope.replaces_id,
            retired_at=scope.retired_at,
            retired_by=scope.retired_by_label,
        )

    @staticmethod
    def run_out(run: ScanRun, scope_names: dict[uuid.UUID, str]) -> RunOut:
        return RunOut(
            id=run.id,
            scope_id=run.scope_id,
            scope_name=scope_names.get(run.scope_id, ""),
            integration_id=run.integration_id,
            targets=_strs(_nets(run.targets)),
            status=run.status,
            requested_by=run.requested_by_label,
            reason=run.reason,
            requested_at=run.requested_at,
            started_at=run.started_at,
            finished_at=run.finished_at,
            progress=run.progress,
            stop_requested=run.stop_requested,
            stopped_by=run.stopped_by_label,
            detail=run.detail,
            gmp_task_id=run.gmp_task_id,
        )

    # --- reading --------------------------------------------------------------------------

    def overview(self, *, include_retired: bool = False, limit: int = 100) -> ScanOverview:
        integrations = {
            i.id: i
            for i in self.db.scalars(
                select(Integration).where(Integration.connector == SCANNER_CONNECTOR)
            )
        }
        query = select(ScanScope).order_by(ScanScope.status, ScanScope.name, ScanScope.created_at)
        if not include_retired:
            query = query.where(ScanScope.status == ScopeStatus.ACTIVE)
        scopes = list(self.db.scalars(query))
        all_names = {s.id: s.name for s in self.db.scalars(select(ScanScope))}
        runs = self.db.scalars(select(ScanRun).order_by(ScanRun.requested_at.desc()).limit(limit))
        busy = set(self.db.scalars(select(ScanRun.scope_id).where(ScanRun.status.in_(_OPEN_RUNS))))
        return ScanOverview(
            scopes=[self.scope_out(s, integrations, busy) for s in scopes],
            runs=[self.run_out(r, all_names) for r in runs],
            scan_logins={
                str(i.id): i.scan_credential_sealed is not None
                for i in integrations.values()
                if i.status is IntegrationStatus.ACTIVE
            },
        )

    # --- scopes: proposed by one person, approved by another --------------------------------

    def propose(self, principal: Principal, body: ScopeIn) -> ApprovalOut:
        integration = self._scanner_integration(body.integration_id)
        payload: dict[str, Any] = body.model_dump(mode="json", exclude={"reason"})
        nets, excl, hours = self._check(payload)
        if payload["replaces_id"] is not None:
            replaced = self._scope(uuid.UUID(payload["replaces_id"]))
            if replaced.status is not ScopeStatus.ACTIVE:
                raise ApiError(409, "scope_retired", "That scope is retired: propose a new one.")
            if replaced.integration_id != integration.id:
                raise ApiError(422, "invalid_scope", "A scope is replaced on its own Greenbone.")
            if self._busy(replaced.id):
                raise ApiError(409, "scope_busy", _BUSY)
        clash = self.db.scalar(
            select(ScanScope.id).where(
                ScanScope.integration_id == integration.id,
                ScanScope.name == body.name,
                ScanScope.status == ScopeStatus.ACTIVE,
            )
        )
        if clash is not None and str(clash) != str(payload["replaces_id"]):
            raise ApiError(409, "name_in_use", "An active scope already has this name.")
        scope_id = uuid.uuid4()
        payload.update(
            scope_id=str(scope_id),
            integration_id=str(integration.id),
            integration_name=integration.name,
            networks=_strs(nets),
            excluded=_strs(excl),
            addresses=address_count(nets),
            hours=hours.describe(),  # what the approver reads, in words
        )
        target = uuid.UUID(payload["replaces_id"]) if payload["replaces_id"] else scope_id
        request = ApprovalService(db=self.db, settings=self.settings, ctx=self.ctx).request(
            principal,
            ApprovalAction.SCAN_SCOPE,
            target_type="scan_scope",
            target_id=target,
            target_label=f"{body.name} on {integration.name}",
            payload=payload,
            reason=body.reason,
        )
        return ApprovalService(db=self.db, settings=self.settings, ctx=self.ctx).to_out(
            principal, request
        )

    def approval_executors(self) -> dict[ApprovalAction, Executor]:
        return {ApprovalAction.SCAN_SCOPE: self._activate}

    def _activate(self, request: ApprovalRequest, approver: User) -> None:
        """Runs on approval. Everything is checked again: the rules, the integration, and the
        scope it replaces, which must still be active."""
        payload = request.payload
        nets, excl, hours = self._check(payload)
        integration = self._scanner_integration(uuid.UUID(payload["integration_id"]))
        replaced: ScanScope | None = None
        if payload.get("replaces_id"):
            replaced = self._scope(uuid.UUID(payload["replaces_id"]), lock=True)
            if replaced.status is not ScopeStatus.ACTIVE:
                raise ApiError(409, "scope_retired", "The scope it replaces was retired meanwhile.")
            if self._busy(replaced.id):  # a scan was queued after the change was proposed
                raise ApiError(409, "scope_busy", _BUSY)
            self._retire(replaced, f"replaced, approved by {approver.email}", approver)
            self.db.flush()
        now = utcnow()
        scope = ScanScope(
            id=uuid.UUID(payload["scope_id"]),
            tenant_id=request.tenant_id,
            integration_id=integration.id,
            name=payload["name"],
            networks=nets,
            excluded=excl,
            days=hours.days,
            start_minute=hours.start_minute,
            end_minute=hours.end_minute,
            timezone=hours.timezone,
            cadence_days=payload.get("cadence_days"),
            next_run_at=now if payload.get("cadence_days") else None,
            status=ScopeStatus.ACTIVE,
            approval_id=request.id,
            replaces_id=replaced.id if replaced else None,
            proposed_by_label=request.requested_by_label,
            approved_by_label=approver.email,
            created_at=now,
        )
        self.db.add(scope)
        self.db.flush()
        self._audit(
            AuditAction.SCAN_SCOPE_ACTIVATED,
            approver,
            "scan_scope",
            scope.id,
            name=scope.name,
            integration=integration.name,
            networks=_strs(nets),
            excluded=_strs(excl),
            hours=hours.describe(),
            cadence_days=scope.cadence_days,
            proposed_by=request.requested_by_label,
            replaces=str(replaced.id) if replaced else None,
        )

    def _retire(self, scope: ScanScope, why: str, actor: Actor) -> None:
        label = actor.email if isinstance(actor, User) else actor
        scope.status = ScopeStatus.RETIRED
        scope.retired_at = utcnow()
        scope.retired_by_label = label[:254]
        for run in self.db.scalars(
            select(ScanRun)
            .where(
                ScanRun.scope_id == scope.id,
                ScanRun.status.in_([RunStatus.QUEUED, RunStatus.RUNNING]),
            )
            .with_for_update()
        ):
            if run.status is RunStatus.QUEUED:
                self._finish(run, RunStatus.CANCELLED, f"its scope was retired ({why})")
            else:
                run.stop_requested = True
                run.stopped_by_label = label[:254]
        self._audit(
            AuditAction.SCAN_SCOPE_RETIRED, actor, "scan_scope", scope.id, name=scope.name, why=why
        )

    def retire(self, principal: Principal, scope_id: uuid.UUID, reason: str) -> ScopeOut:
        """Immediate: reducing what Palisade may scan never waits for a second person."""
        scope = self._scope(scope_id, lock=True)
        if scope.status is not ScopeStatus.ACTIVE:
            raise ApiError(409, "scope_retired", "This scope is already retired.")
        self._retire(scope, reason, principal.user)
        self.db.commit()
        integration = self.db.get(Integration, scope.integration_id)
        return self.scope_out(scope, {scope.integration_id: integration} if integration else {})

    # --- scans: queued by people or by a scope's cadence; run by the worker -------------------

    def request_run(self, principal: Principal, body: RunIn) -> RunOut:
        scope = self._scope(body.scope_id)
        if scope.status is not ScopeStatus.ACTIVE:
            raise ApiError(409, "scope_retired", "This scope is retired.")
        self._scanner_integration(scope.integration_id)
        try:
            targets = check_targets(body.targets, _nets(scope.networks))
        except ScopeError as exc:
            raise ApiError(422, "invalid_targets", str(exc)) from None
        run = self._queue(scope, targets, principal.user, body.reason)
        self.db.commit()
        return self.run_out(run, {scope.id: scope.name})

    def _queue(
        self, scope: ScanScope, targets: list[Network], actor: Actor, reason: str | None
    ) -> ScanRun:
        waiting = self.db.scalar(
            select(ScanRun.id).where(
                ScanRun.scope_id == scope.id,
                ScanRun.status == RunStatus.QUEUED,
                ScanRun.targets == targets,
            )
        )
        if waiting is not None:
            raise ApiError(409, "scan_already_queued", "The same scan is already waiting.")
        run = ScanRun(
            id=uuid.uuid4(),
            tenant_id=scope.tenant_id,
            scope_id=scope.id,
            integration_id=scope.integration_id,
            targets=targets,
            status=RunStatus.QUEUED,
            requested_by_id=actor.id if isinstance(actor, User) else None,
            requested_by_label=actor.email if isinstance(actor, User) else actor,
            reason=reason,
            requested_at=utcnow(),
            stop_requested=False,
        )
        self.db.add(run)
        self.db.flush()
        self._audit(
            AuditAction.SCAN_REQUESTED,
            actor,
            "scan_run",
            run.id,
            scope=scope.name,
            targets=_strs(targets),
            reason=reason,
        )
        return run

    def cancel(self, principal: Principal, run_id: uuid.UUID) -> RunOut:
        run = self.db.get(ScanRun, run_id, with_for_update=True)
        if run is None:
            raise run_not_found()
        if run.status is RunStatus.QUEUED:
            self._finish(run, RunStatus.CANCELLED, f"cancelled by {principal.user.email}")
        elif run.status is RunStatus.RUNNING:
            if run.stop_requested:
                raise ApiError(409, "already_stopping", "This scan is already being stopped.")
            run.stop_requested = True
            run.stopped_by_label = principal.user.email
        else:
            raise ApiError(409, "scan_finished", "This scan has already finished.")
        self._audit(AuditAction.SCAN_CANCELLED, principal.user, "scan_run", run.id)
        self.db.commit()
        scope = self.db.get(ScanScope, run.scope_id)
        return self.run_out(run, {run.scope_id: scope.name if scope else ""})

    @staticmethod
    def _finish(run: ScanRun, status: RunStatus, detail: str) -> None:
        run.status = status
        run.finished_at = utcnow()
        run.detail = detail[:300]

    # --- the worker ---------------------------------------------------------------------------

    def tick(self, credentials: SecretBox, scan_box: ScanBox | None) -> TickResult:
        """One pass for this tenant: queue regular scans, follow running ones, start the next."""
        result = TickResult()
        now = utcnow()
        for scope in self.db.scalars(
            select(ScanScope)
            .where(
                ScanScope.status == ScopeStatus.ACTIVE,
                ScanScope.cadence_days.is_not(None),
                ScanScope.next_run_at <= now,
            )
            .with_for_update(skip_locked=True)
        ):
            busy = self.db.scalar(
                select(ScanRun.id).where(
                    ScanRun.scope_id == scope.id,
                    ScanRun.status.in_([RunStatus.QUEUED, RunStatus.RUNNING]),
                )
            )
            scope.next_run_at = now + timedelta(days=scope.cadence_days or 1)
            if busy is None:
                self._queue(scope, _nets(scope.networks), SCHEDULER, "the scope's regular scan")
                result.queued += 1
        self.db.commit()

        running = list(self.db.scalars(select(ScanRun).where(ScanRun.status == RunStatus.RUNNING)))
        for run in running:
            self._follow(run, credentials, scan_box, result)
        queued = list(
            self.db.scalars(
                select(ScanRun)
                .where(ScanRun.status == RunStatus.QUEUED)
                .order_by(ScanRun.requested_at)
            )
        )
        for run in queued:
            self._maybe_start(run, credentials, scan_box, result)
        return result

    def _logins(
        self, integration: Integration, credentials: SecretBox, scan_box: ScanBox | None
    ) -> tuple[str, str] | str:
        """(scan login, observer's user name), or why a scan cannot start yet."""
        if scan_box is None:
            return "waiting: this worker holds no scan key (make scan-key)"
        if integration.scan_credential_sealed is None:
            return "waiting: no scan login is set (make scan-login)"
        if integration.credential_sealed is None:
            return "waiting: the integration has no reading login"
        if not tls_policy(integration).trusted:
            return "waiting: pin Greenbone's certificate first"
        try:
            scan_login = scan_box.open(
                integration.scan_credential_sealed,
                integration_id=integration.id,
                tenant_id=integration.tenant_id,
            )
            observer = credentials.open(
                integration.credential_sealed,
                integration_id=integration.id,
                tenant_id=integration.tenant_id,
            )
        except CredentialError as exc:
            return f"waiting: {exc}"
        return scan_login, split_login(observer)[0]

    def _connection(self, integration: Integration) -> GmpConnection:
        target = parse_target(
            integration.base_url or "",
            allow_http=False,
            default_port=CONNECTORS[SCANNER_CONNECTOR].default_port,
        )
        return GmpConnection(
            target,
            tls=tls_policy(integration),
            timeout_seconds=self.settings.integration_api_timeout_seconds,
            allow_loopback=not self.settings.is_deployed,
            egress_networks=self.settings.egress_networks(),
        )

    def _wait(self, run: ScanRun, why: str, result: TickResult) -> None:
        if run.detail != why[:300]:
            run.detail = why[:300]
        result.waiting.append(why)

    def _maybe_start(
        self,
        run: ScanRun,
        credentials: SecretBox,
        scan_box: ScanBox | None,
        result: TickResult,
    ) -> None:
        run = self.db.get(ScanRun, run.id, with_for_update=True) or run
        if run.status is not RunStatus.QUEUED:
            return
        scope = self._scope(run.scope_id)
        integration = self.db.get(Integration, run.integration_id)
        now = utcnow()
        if scope.status is not ScopeStatus.ACTIVE:
            self._finish(run, RunStatus.CANCELLED, "its scope was retired")
            self.db.commit()
            return
        if integration is None or integration.status is not IntegrationStatus.ACTIVE:
            self._wait(run, "waiting: the Greenbone integration is not active", result)
            self.db.commit()
            return
        hours = _hours(scope)
        if not hours.is_open(now):
            opens = hours.next_open(now)
            self._wait(
                run,
                f"waiting for the scope's hours ({hours.describe()})"
                + (f"; next {opens.strftime('%a %H:%M')}" if opens else ""),
                result,
            )
            self.db.commit()
            return
        busy = self.db.scalar(
            select(ScanRun.id).where(
                ScanRun.integration_id == run.integration_id, ScanRun.status == RunStatus.RUNNING
            )
        )
        if busy is not None:
            self._wait(run, "waiting: another scan is running on this Greenbone", result)
            self.db.commit()
            return

        name = f"Palisade {scope.name}: {str(run.id)[:8]}"
        if integration.mode is IntegrationMode.SIMULATED:
            self._started(run, scope, None, None, "SIMULATED: no network touched")
            result.started += 1
            return
        logins = self._logins(integration, credentials, scan_box)
        if isinstance(logins, str):
            self._wait(run, logins, result)
            self.db.commit()
            return
        scan_login, observer = logins
        targets, excluded = _strs(_nets(run.targets)), _strs(_nets(scope.excluded))
        self.db.commit()  # no lock held while Greenbone answers
        target_id = task_id = None
        try:
            with self._connection(integration) as connection:
                scanner = GmpScanner(connection, scan_login)
                target_id = scanner.create_target(
                    name, targets, excluded, self.settings.scan_port_list_id
                )
                task_id = scanner.create_task(
                    name, target_id, self.settings.scan_config_id, self.settings.scan_scanner_id
                )
                scanner.share(task_id, observer)
                scanner.start(task_id)
        except (UnsafeTargetError, TransportError) as exc:
            run = self.db.get(ScanRun, run.id, with_for_update=True) or run
            run.gmp_target_id, run.gmp_task_id = target_id, task_id
            self._finish(run, RunStatus.FAILED, f"Greenbone could not start it: {exc}{_hint(exc)}")
            self._audit(
                AuditAction.SCAN_FAILED,
                SCHEDULER,
                "scan_run",
                run.id,
                AuditResult.FAILURE,
                reason=str(exc)[:200],
            )
            self.db.commit()
            result.failed += 1
            return
        run = self.db.get(ScanRun, run.id, with_for_update=True) or run
        self._started(run, scope, target_id, task_id, f"started in Greenbone as {name}")
        result.started += 1

    def _started(
        self,
        run: ScanRun,
        scope: ScanScope,
        target_id: str | None,
        task_id: str | None,
        detail: str,
    ) -> None:
        run.status = RunStatus.RUNNING
        run.started_at = utcnow()
        run.progress = 0
        run.gmp_target_id, run.gmp_task_id = target_id, task_id
        run.detail = detail[:300]
        self._audit(
            AuditAction.SCAN_STARTED,
            SCHEDULER,
            "scan_run",
            run.id,
            scope=scope.name,
            targets=_strs(_nets(run.targets)),
            gmp_task_id=task_id,
        )
        self.db.commit()

    def _end(self, run: ScanRun, status: RunStatus, detail: str, result: TickResult) -> None:
        self._finish(run, status, detail)
        action = {
            RunStatus.DONE: AuditAction.SCAN_FINISHED,
            RunStatus.STOPPED: AuditAction.SCAN_STOPPED,
        }.get(status, AuditAction.SCAN_FAILED)
        self._audit(action, SCHEDULER, "scan_run", run.id, detail=detail[:200])
        if status is RunStatus.DONE:
            result.finished += 1
        elif status is RunStatus.STOPPED:
            result.stopped += 1
        else:
            result.failed += 1
        self.db.commit()

    def _follow(
        self,
        run: ScanRun,
        credentials: SecretBox,
        scan_box: ScanBox | None,
        result: TickResult,
    ) -> None:
        run = self.db.get(ScanRun, run.id, with_for_update=True) or run
        if run.status is not RunStatus.RUNNING:
            return
        scope = self._scope(run.scope_id)
        integration = self.db.get(Integration, run.integration_id)
        why_stop: str | None = None
        if run.stop_requested:
            why_stop = f"stopped at the request of {run.stopped_by_label or 'someone'}"
        elif scope.status is not ScopeStatus.ACTIVE:
            why_stop = "stopped: its scope was retired"
        elif not _hours(scope).is_open(utcnow()):
            why_stop = "stopped: the scope's hours ended"

        if integration is None or integration.mode is IntegrationMode.SIMULATED:
            if why_stop:
                self._end(run, RunStatus.STOPPED, why_stop, result)
            else:
                run.progress = 100
                self._end(run, RunStatus.DONE, "SIMULATED scan finished", result)
            return
        logins = self._logins(integration, credentials, scan_box)
        if isinstance(logins, str) or run.gmp_task_id is None:
            self._wait(run, logins if isinstance(logins, str) else "no Greenbone task", result)
            self.db.commit()
            return
        task_id = run.gmp_task_id
        self.db.commit()
        try:
            with self._connection(integration) as connection:
                scanner = GmpScanner(connection, logins[0])
                if why_stop:
                    scanner.stop(task_id)
                    state = None
                else:
                    state = scanner.state(task_id)
        except (UnsafeTargetError, TransportError) as exc:
            run = self.db.get(ScanRun, run.id, with_for_update=True) or run
            self._wait(run, f"could not reach Greenbone to follow the scan: {exc}", result)
            self.db.commit()
            return
        run = self.db.get(ScanRun, run.id, with_for_update=True) or run
        if why_stop:
            self._end(run, RunStatus.STOPPED, why_stop, result)
            return
        if state is None:  # pragma: no cover - set whenever why_stop is not
            return
        run.gmp_report_id = state.report_id or run.gmp_report_id
        if state.done:
            run.progress = 100
            self._end(
                run, RunStatus.DONE, "finished: its results arrive with the next sync", result
            )
        elif state.ended_without_finishing:
            self._end(run, RunStatus.STOPPED, f"Greenbone reports the scan {state.status}", result)
        else:
            run.progress = state.progress
            run.detail = f"Greenbone: {state.status}"[:300]
            self.db.commit()


_FEED_OBJECTS = ("Failed to find port_list", "Failed to find config", "Failed to find scanner")


def _hint(exc: Exception) -> str:
    """What to do when Greenbone hides its feed's objects from the scan-only account."""
    if any(marker in str(exc) for marker in _FEED_OBJECTS):
        return (
            ". The scan-only account cannot see Greenbone's port list, scan configuration or"
            " scanner: run make greenbone again, which shares them with its role"
        )
    return ""


_OPEN_RUNS = (RunStatus.QUEUED, RunStatus.RUNNING)
_BUSY = (
    "A scan in this scope is queued or running. Cancel it or let it finish, then propose the"
    " change: a scope changes only while nothing is using it."
)
