"""Wazuh alerts into Detections, and the scheduled worker (ADR-0010).

Against a stand-in Wazuh over real TLS: its server API for agents, its indexer for alerts.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app import worker
from app.core.config import DbRole
from app.db.session import build_engine, build_session_factory
from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.security.secrets import SecretBox
from app.services.audit import AuditAction
from app.worker import run_once
from tests.conftest import make_settings
from tests.fake_wazuh import FakeWazuh, agent, alert, running_fake_wazuh
from tests.helpers import audit_entries, bearer, create_tenant, create_user, session_token

pytestmark = [pytest.mark.security, pytest.mark.db]


def _headers(app: FastAPI, email: str, role: Role, tenant_id: uuid.UUID = LAB_TENANT_ID):  # type: ignore[no-untyped-def]
    user = create_user(
        app, email, role=role, tenant_id=tenant_id, mfa_enabled=True, mfa_secret=b"x"
    )
    return bearer(session_token(app, user))


@pytest.fixture
def eng(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "erin@example.com", Role.SECURITY_ENGINEER)


@pytest.fixture
def wazuh() -> Iterator[FakeWazuh]:
    """One stand-in answering as both the server API (agents) and the indexer (alerts)."""
    with running_fake_wazuh() as server:
        server.agents = [agent("000", "wazuh.manager"), agent("001", "dc01.corp.example")]
        server.alerts = [
            alert("a.1", at="2099-01-01T10:00:00.000+0000", level=5),
            alert("a.2", at="2099-01-01T10:00:00.000+0000", level=12, rule_id="92213"),
            alert(
                "a.3",
                at="2099-01-01T10:05:00.000+0000",
                level=15,
                agent_id="777",
                agent_name="not-in-assets",
                mitre=(),
            ),
            alert("a.4", at="2099-01-01T10:06:00.000+0000", level=1),  # below the stored level
        ]
        yield server


def _register(
    client: TestClient, headers: dict[str, str], server: FakeWazuh, connector: str
) -> str:
    created = client.post(
        "/api/v1/integrations",
        headers=headers,
        json={
            "connector": connector,
            "name": f"{connector} lab",
            "mode": "LIVE",
            "base_url": server.url,
            "credential": server.login,
        },
    )
    assert created.status_code == 201, created.text
    integration_id = created.json()["id"]
    seen = client.post(f"/api/v1/integrations/{integration_id}/tls/inspect", headers=headers)
    client.put(
        f"/api/v1/integrations/{integration_id}/tls/pin",
        headers=headers,
        json={"sha256": seen.json()["sha256"]},
    )
    return str(integration_id)


def test_the_indexer_health_check_signs_in_and_counts_recent_alerts(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    health = db_client.post(f"/api/v1/integrations/{indexer}/health-check", headers=eng).json()
    assert health["outcome"] == "HEALTHY"
    assert health["detail"].startswith("signed in as palisade: ")
    assert health["detail"].endswith("alerts of level 3+ in the last 24 hours")


def test_alerts_sync_into_detections_linked_to_their_assets(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    server_api = _register(db_client, eng, wazuh, "wazuh")
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    db_client.post(f"/api/v1/integrations/{server_api}/sync", headers=eng)

    sync = db_client.post(f"/api/v1/integrations/{indexer}/sync", headers=eng).json()
    assert (sync["kind"], sync["provenance"], sync["total"], sync["created"]) == (
        "alerts",
        "LIVE",
        3,
        3,
    )
    assert sync["detail"] == (
        "3 alerts: 3 new (2 critical or high); 0 vulnerabilities: 0 new, 0 reopened, 0 resolved, "
        "0 open (incomplete read, nothing resolved: Wazuh has not written vulnerability data yet)"
    )

    page = db_client.get("/api/v1/detections", headers=eng).json()
    assert [d["source_ref"] for d in page["items"]] == ["a.3", "a.2", "a.1"]  # newest first
    by_ref = {d["source_ref"]: d for d in page["items"]}
    assert [by_ref[r]["severity"] for r in ("a.1", "a.2", "a.3")] == ["low", "high", "critical"]
    dc01 = db_client.get("/api/v1/assets?q=dc01", headers=eng).json()["items"][0]
    assert by_ref["a.1"]["asset_id"] == dc01["id"]
    assert by_ref["a.3"]["asset_id"] is None  # agent 777 is not in the inventory
    assert by_ref["a.1"]["mitre_techniques"] == ["T1110.001"]
    assert all(d["provenance"] == "LIVE" for d in page["items"])
    assert by_ref["a.1"]["integration_id"] == indexer
    (entry,) = [
        e
        for e in audit_entries(db_app, AuditAction.INTEGRATION_SYNCED)
        if e.details and e.details.get("kind") == "alerts"
    ]
    assert entry.details is not None
    assert entry.details["new_by_severity"] == {"critical": 1, "high": 1, "low": 1}


def test_later_syncs_read_only_new_alerts_and_never_store_one_twice(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    sync = f"/api/v1/integrations/{indexer}/sync"
    db_client.post(sync, headers=eng)
    again = db_client.post(sync, headers=eng).json()
    assert (again["total"], again["created"]) == (0, 0)  # resumed after the cursor

    wazuh.alerts.append(alert("a.5", at="2099-01-01T11:00:00.000+0000", level=7))
    third = db_client.post(sync, headers=eng).json()
    assert (third["total"], third["created"]) == (1, 1)
    assert db_client.get("/api/v1/detections", headers=eng).json()["total"] == 4


def test_alerts_from_another_tenants_audit_trail_stay_out_of_this_tenants_detections(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    wazuh: FakeWazuh,
    migrator_engine: Engine,
) -> None:
    # One Wazuh watches every tenant's audit export (ADR-0011): the brute-force alert raised from
    # other-co's trail names other-co and must not reach lab's Detections, or lab would see
    # other-co's accounts and addresses.
    other = create_tenant(migrator_engine, "other-co")
    other_eng = _headers(db_app, "oscar@other.example", Role.SECURITY_ENGINEER, other)
    wazuh.alerts = [
        alert(
            "p.1",
            at="2099-01-01T10:00:00.000+0000",
            level=10,
            rule_id="100202",
            palisade_tenant="lab",
        ),
        alert(
            "p.2",
            at="2099-01-01T10:00:01.000+0000",
            level=10,
            rule_id="100202",
            palisade_tenant="other-co",
        ),
        alert("p.3", at="2099-01-01T10:00:02.000+0000", level=7),  # an agent's: no tenant
    ]
    for headers in (eng, other_eng):
        indexer = _register(db_client, headers, wazuh, "wazuh_indexer")
        db_client.post(f"/api/v1/integrations/{indexer}/sync", headers=headers)
    lab = {
        d["source_ref"] for d in db_client.get("/api/v1/detections", headers=eng).json()["items"]
    }
    theirs = {
        d["source_ref"]
        for d in db_client.get("/api/v1/detections", headers=other_eng).json()["items"]
    }
    assert lab == {"p.1", "p.3"}
    assert theirs == {"p.2", "p.3"}
    health = db_client.post(f"/api/v1/integrations/{indexer}/health-check", headers=other_eng)
    assert "2 alerts" in health.json()["detail"]


def test_detections_can_be_filtered(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    db_client.post(f"/api/v1/integrations/{indexer}/sync", headers=eng)
    get = lambda q: db_client.get(f"/api/v1/detections?{q}", headers=eng).json()  # noqa: E731
    assert [d["source_ref"] for d in get("severity=critical&severity=high")["items"]] == [
        "a.3",
        "a.2",
    ]
    assert [d["source_ref"] for d in get("technique=t1110.001")["items"]] == ["a.2", "a.1"]
    assert [d["source_ref"] for d in get("q=not-in-assets")["items"]] == ["a.3"]
    assert [d["source_ref"] for d in get("q=92213")["items"]] == ["a.2"]
    assert get("provenance=SIMULATED")["total"] == 0
    assert db_client.get("/api/v1/detections?technique=nope", headers=eng).status_code == 422
    one = get("q=92213")["items"][0]
    assert db_client.get(f"/api/v1/detections/{one['id']}", headers=eng).json() == one
    assert db_client.get(f"/api/v1/detections/{uuid.uuid4()}", headers=eng).status_code == 404


def test_a_simulated_indexer_produces_simulated_detections(
    db_client: TestClient, eng: dict[str, str]
) -> None:
    for connector in ("wazuh", "wazuh_indexer"):
        created = db_client.post(
            "/api/v1/integrations",
            headers=eng,
            json={"connector": connector, "name": f"Demo {connector}", "mode": "SIMULATED"},
        ).json()
        first = db_client.post(f"/api/v1/integrations/{created['id']}/sync", headers=eng).json()
        assert first["provenance"] == "SIMULATED"
    assert first["kind"] == "alerts"
    assert first["created"] > 0
    again = db_client.post(f"/api/v1/integrations/{created['id']}/sync", headers=eng).json()
    assert again["created"] == 0  # the same hours again: nothing stored twice
    page = db_client.get("/api/v1/detections", headers=eng).json()
    assert {d["provenance"] for d in page["items"]} == {"SIMULATED"}
    assert any(d["asset_id"] for d in page["items"])  # linked to the simulated hosts
    counts = page["last_24_hours"]
    assert sum(counts.values()) == page["total"]


def test_who_can_see_detections(
    db_app: FastAPI, db_client: TestClient, migrator_engine: Engine, wazuh: FakeWazuh
) -> None:
    engineer = _headers(db_app, "erin@example.com", Role.SECURITY_ENGINEER)
    indexer = _register(db_client, engineer, wazuh, "wazuh_indexer")
    db_client.post(f"/api/v1/integrations/{indexer}/sync", headers=engineer)
    analyst = _headers(db_app, "ana@example.com", Role.SECURITY_ANALYST)
    assert db_client.get("/api/v1/detections", headers=analyst).json()["total"] == 3
    refused = db_client.post(f"/api/v1/integrations/{indexer}/sync", headers=analyst)
    assert refused.status_code == 403
    other = create_tenant(migrator_engine, "other-co")
    outsider = _headers(db_app, "olga@other.example", Role.SECURITY_ANALYST, other)
    assert db_client.get("/api/v1/detections", headers=outsider).json()["total"] == 0


def test_a_detection_cannot_be_edited_or_deleted_by_the_app(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    db_client.post(f"/api/v1/integrations/{indexer}/sync", headers=eng)
    engine = build_engine(make_settings(), DbRole.APP)
    try:
        for statement in (
            "UPDATE palisade.detections SET severity = 'low'",
            "DELETE FROM palisade.detections",
        ):
            with engine.begin() as conn:
                conn.execute(
                    text("SELECT set_config('palisade.tenant_id', :t, true)"),
                    {"t": str(LAB_TENANT_ID)},
                )
                with pytest.raises(DBAPIError, match="permission denied"):
                    conn.execute(text(statement))
    finally:
        engine.dispose()


# --- The worker --------------------------------------------------------------------------


def test_the_worker_syncs_every_active_integration_in_every_tenant(
    db_app: FastAPI,
    db_client: TestClient,
    migrator_engine: Engine,
    eng: dict[str, str],
    wazuh: FakeWazuh,
) -> None:
    _register(db_client, eng, wazuh, "wazuh")
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    other = create_tenant(migrator_engine, "other-co")
    outsider = _headers(db_app, "olga@other.example", Role.SECURITY_ENGINEER, other)
    db_client.post(
        "/api/v1/integrations",
        headers=outsider,
        json={"connector": "wazuh", "name": "Their demo", "mode": "SIMULATED"},
    )

    settings = make_settings()
    engine = build_engine(settings, DbRole.APP)
    try:
        result = run_once(engine, build_session_factory(engine), settings, SecretBox(settings))
    finally:
        engine.dispose()
    assert (result.synced, result.failed, result.skipped_locked) == (3, 0, False)
    assert db_client.get("/api/v1/assets", headers=eng).json()["total"] == 2
    detections = db_client.get("/api/v1/detections", headers=eng).json()["items"]
    assert len(detections) == 3
    assert all(d["asset_id"] or d["host_name"] == "not-in-assets" for d in detections)
    assert db_client.get("/api/v1/assets", headers=outsider).json()["total"] == 6
    scheduled = [
        e
        for e in audit_entries(db_app, AuditAction.INTEGRATION_SYNCED)
        if e.actor_label == "scheduler"
    ]
    assert len(scheduled) == 2  # this tenant's two; the other tenant's is in its own chain
    integration = db_client.get(f"/api/v1/integrations/{indexer}", headers=eng).json()
    assert integration["last_synced_at"] is not None


def test_a_scheduled_run_that_changes_nothing_is_not_audited(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    _register(db_client, eng, wazuh, "wazuh_indexer")
    settings = make_settings()
    engine = build_engine(settings, DbRole.APP)
    factory = build_session_factory(engine)
    try:
        run_once(engine, factory, settings, SecretBox(settings))
        before = len(audit_entries(db_app, AuditAction.INTEGRATION_SYNCED))
        run_once(engine, factory, settings, SecretBox(settings))
        assert len(audit_entries(db_app, AuditAction.INTEGRATION_SYNCED)) == before
    finally:
        engine.dispose()


def test_a_failing_integration_does_not_stop_the_others(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    server_api = _register(db_client, eng, wazuh, "wazuh")
    db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh_indexer", "name": "No login", "base_url": wazuh.url},
    )
    settings = make_settings()
    engine = build_engine(settings, DbRole.APP)
    try:
        result = run_once(engine, build_session_factory(engine), settings, SecretBox(settings))
    finally:
        engine.dispose()
    assert (result.synced, result.failed) == (1, 1)
    assert db_client.get(f"/api/v1/integrations/{server_api}", headers=eng).json()["sync_detail"]


def test_only_one_worker_syncs_at_a_time(wazuh: FakeWazuh) -> None:
    settings = make_settings()
    engine = build_engine(settings, DbRole.APP)
    try:
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as holder:
            assert holder.scalar(text("SELECT pg_try_advisory_lock(7142026501)"))
            result = run_once(engine, build_session_factory(engine), settings, SecretBox(settings))
            holder.execute(text("SELECT pg_advisory_unlock(7142026501)"))
    finally:
        engine.dispose()
    assert result.skipped_locked is True


def test_the_worker_reports_healthy_only_while_runs_keep_finishing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    beat = tmp_path / "beat"
    monkeypatch.setattr(worker, "HEARTBEAT", beat)
    monkeypatch.setenv("PALISADE_SYNC_INTERVAL_SECONDS", "30")
    assert worker.healthy() is False  # no run yet
    beat.touch()
    assert worker.healthy() is True
    old = time.time() - 200
    os.utime(beat, (old, old))
    assert worker.healthy() is False  # runs stopped finishing
    assert worker.main(["--healthy"]) == 1


def test_the_worker_runs_once_from_the_command_line(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh", "name": "Demo", "mode": "SIMULATED"},
    )
    monkeypatch.setattr(worker, "get_settings", make_settings)
    monkeypatch.setattr(worker, "configure_logging", lambda level: None)
    assert worker.main(["--once"]) == 0
    assert db_client.get("/api/v1/assets", headers=eng).json()["total"] == 6


def test_the_worker_needs_the_encryption_key_and_not_the_jwt_key() -> None:
    # The worker container holds no JWT signing key (it never signs anyone in): opening stored
    # tool logins must not depend on it. CI caught the worker refusing to start without it.
    settings = make_settings().model_copy(update={"jwt_signing_key": None})
    box = SecretBox(settings)
    integration_id, tenant_id = uuid.uuid4(), uuid.uuid4()
    sealed = box.seal("palisade:x", integration_id=integration_id, tenant_id=tenant_id)
    assert box.open(sealed, integration_id=integration_id, tenant_id=tenant_id) == "palisade:x"
    with pytest.raises(RuntimeError, match="PALISADE_MFA_ENCRYPTION_KEY must be set"):
        SecretBox(settings.model_copy(update={"mfa_encryption_key": None}))


def test_the_worker_audits_a_failure_when_it_starts_not_every_run(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    wazuh.password = "rotated-on-the-wazuh-side"  # nosec B105
    settings = make_settings()
    engine = build_engine(settings, DbRole.APP)
    factory = build_session_factory(engine)
    try:
        for _ in range(3):
            run_once(engine, factory, settings, SecretBox(settings))
    finally:
        engine.dispose()
    failures = [
        e for e in audit_entries(db_app, AuditAction.INTEGRATION_SYNCED) if e.result == "failure"
    ]
    assert len(failures) == 1
    detail = db_client.get(f"/api/v1/integrations/{indexer}", headers=eng).json()["sync_detail"]
    assert detail == "failed: the Wazuh indexer refused the stored login"
