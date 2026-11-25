"""Integration registry service (ADR-0032): list integrations, run connection tests.

Every test is recorded (integration_connection_tests) and audited. The adapter's result passes
through check_result first, so no code path can store a status the adapter did not earn.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.core.config import Settings
from app.core.errors import ApiError
from app.core.provenance import Provenance
from app.integrations import catalogue
from app.integrations.base import (
    ConnectionResult,
    IntegrationDefinition,
    IntegrationStatus,
    check_result,
    missing_settings,
)
from app.models.audit import AuditResult
from app.models.integration import ConnectionTest, IntegrationState
from app.models.user import User
from app.schemas.integrations import (
    ConnectionTestOut,
    IntegrationDetail,
    IntegrationOut,
    PrerequisiteOut,
)
from app.services import audit
from app.services.audit import AuditAction, RequestContext

RECENT_TESTS = 10


def _definition(key: str) -> IntegrationDefinition:
    definition = catalogue.BY_KEY.get(key)
    if definition is None:
        raise ApiError(404, "not_found", "No such integration.")
    return definition


def _untested(definition: IntegrationDefinition, settings: Settings) -> ConnectionResult:
    """Status before any test has run: what the adapter would say, without calling anyone."""
    adapter = catalogue.adapter_for(definition)
    if definition.simulated_until_real:
        return adapter.test_connection(settings)
    missing = missing_settings(definition, settings)
    if missing:
        return adapter.test_connection(settings)
    return ConnectionResult(
        ok=False,
        status=IntegrationStatus.NOT_VERIFIED,
        provenance=Provenance.LOCAL,
        detail="Not tested yet.",
    )


def _out(
    definition: IntegrationDefinition, state: IntegrationState | None, settings: Settings
) -> IntegrationOut:
    adapter = catalogue.adapter_for(definition)
    if state is None:
        current = _untested(definition, settings)
        status, provenance, detail = current.status, current.provenance, current.detail
        granted: list[str] = []
    else:
        status, provenance, detail = state.status, state.provenance, state.detail
        granted = list(state.granted_permissions)
    return IntegrationOut(
        key=definition.key,
        name=definition.name,
        provider=definition.provider,
        category=definition.category,
        auth_method=definition.auth_method,
        mode=adapter.mode,
        status=status,
        provenance=provenance,
        real_provenance=definition.real_provenance,
        permissions_requested=list(definition.permissions),
        permissions_granted=granted,
        prerequisites=[PrerequisiteOut(kind=p.kind, text=p.text) for p in definition.prerequisites],
        settings_required=[f"PALISADE_{name.upper()}" for name in definition.settings],
        data_sources=list(definition.data_sources),
        actions=list(definition.actions),
        phase=definition.phase,
        notes=definition.notes,
        detail=detail,
        last_tested_at=state.last_tested_at if state else None,
        last_success_at=state.last_success_at if state else None,
        last_error=state.last_error if state else None,
        last_error_at=state.last_error_at if state else None,
    )


def list_integrations(db: Session, settings: Settings) -> list[IntegrationOut]:
    states = {s.key: s for s in db.scalars(select(IntegrationState))}
    return [_out(d, states.get(d.key), settings) for d in catalogue.DEFINITIONS]


def get_integration(db: Session, key: str, settings: Settings) -> IntegrationDetail:
    definition = _definition(key)
    tests = db.scalars(
        select(ConnectionTest)
        .where(ConnectionTest.integration_key == key)
        .order_by(ConnectionTest.tested_at.desc())
        .limit(RECENT_TESTS)
    ).all()
    base = _out(definition, db.get(IntegrationState, key), settings)
    return IntegrationDetail(
        **base.model_dump(),
        recent_tests=[
            ConnectionTestOut(
                tested_at=t.tested_at,
                actor_label=t.actor_label,
                ok=t.ok,
                status=t.status,
                provenance=t.provenance,
                detail=t.detail,
                missing=list(t.missing),
            )
            for t in tests
        ],
    )


def run_connection_test(
    db: Session, key: str, *, actor: User, ctx: RequestContext, settings: Settings
) -> IntegrationDetail:
    definition = _definition(key)
    adapter = catalogue.adapter_for(definition)
    result = check_result(adapter, adapter.test_connection(settings))
    now = utcnow()

    state = db.get(IntegrationState, key)
    if state is None:
        state = IntegrationState(key=key, last_tested_at=now)
        db.add(state)
    state.status = result.status
    state.provenance = result.provenance
    state.detail = result.detail
    state.granted_permissions = list(result.granted_permissions)
    state.last_tested_at = now
    if result.ok:
        state.last_success_at = now
    elif result.status is IntegrationStatus.ERROR:
        state.last_error, state.last_error_at = result.detail, now

    db.add(
        ConnectionTest(
            integration_key=key,
            tested_at=now,
            actor_id=actor.id,
            actor_label=actor.email,
            ok=result.ok,
            status=result.status,
            provenance=result.provenance,
            detail=result.detail,
            missing=list(result.missing),
        )
    )
    audit.record(
        db,
        action=AuditAction.INTEGRATION_TESTED,
        result=AuditResult.SUCCESS if result.ok else AuditResult.FAILURE,
        actor=actor,
        ctx=ctx,
        resource_type="integration",
        resource_id=key,
        details={
            "status": result.status.value,
            "provenance": result.provenance.value,
            "mode": adapter.mode.value,
            "missing": list(result.missing),
        },
    )
    db.commit()
    return get_integration(db, key, settings)
