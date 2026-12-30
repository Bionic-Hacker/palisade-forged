"""Scans under approval (ADR-0023), end to end against the stand-in Greenbone.

Scopes need a second person; the database refuses a scope nobody approved and a scan outside its
scope; the worker starts, follows and stops scans with the scan-only login that the API cannot
open; and a finished scan's report is read by the ordinary sync, through the Observer.
"""

from __future__ import annotations

import io
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app import cli
from app.core.config import DbRole, Settings
from app.db.session import build_engine, build_session_factory
from app.db.tenancy import bind_tenant
from app.models.user import Role
from app.security.secrets import CredentialError, ScanBox, SecretBox
from app.services.audit import SYSTEM_CONTEXT, AuditAction
from app.services.scans import ScanService, TickResult
from tests.conftest import make_settings
from tests.fake_gmp import FakeGmp, result, running_fake_gmp
from tests.helpers import LAB_TENANT_ID, audit_entries
from tests.integration.test_greenbone_connector import _headers, _pin, _register, _sync

pytestmark = [pytest.mark.db]

SCAN_KEY = Fernet.generate_key().decode()
LAB_NET = "10.20.1.0/24"
HOST = "10.20.1.15"
CVE = "CVE-2024-6387"


@pytest.fixture
def eng(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "erin@example.com", Role.SECURITY_ENGINEER)


@pytest.fixture
def eng2(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "ezra@example.com", Role.SECURITY_ENGINEER)


@pytest.fixture
def manager(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "maya@example.com", Role.VULNERABILITY_MANAGER)


@pytest.fixture
def gvmd() -> Iterator[FakeGmp]:
    with running_fake_gmp() as server:
        yield server


def worker_settings(**extra: object) -> Settings:
    return make_settings(scan_credential_key=SCAN_KEY, **extra)


def _tick(settings: Settings | None = None) -> TickResult:
    settings = settings or worker_settings()
    engine = build_engine(settings, DbRole.APP)
    try:
        with build_session_factory(engine)() as db:
            bind_tenant(db, LAB_TENANT_ID)
            try:
                scan_box: ScanBox | None = ScanBox(settings)
            except CredentialError:
                scan_box = None
            return ScanService(db=db, settings=settings, ctx=SYSTEM_CONTEXT).tick(
                SecretBox(settings), scan_box
            )
    finally:
        engine.dispose()


def _set_scan_login(name: str, login: str, settings: Settings | None = None) -> str:
    out = io.StringIO()
    code = cli.main(
        ["set-scan-login", "--tenant", "lab", "--integration", name],
        settings=settings or worker_settings(),
        out=out,
        stdin=io.StringIO(login + "\n"),
    )
    assert code == 0, out.getvalue()
    return out.getvalue()


def _live(client: TestClient, eng: dict[str, str], gvmd: FakeGmp, *, login: bool = True) -> str:
    integration = _register(client, eng, gvmd)
    _pin(client, eng, integration)
    if login:
        _set_scan_login("Greenbone lab", gvmd.login("palisade-scanner"))
    return integration


def _always() -> dict[str, Any]:
    return {"days": 127, "start_minute": 0, "end_minute": 1440, "timezone": "UTC"}


def _propose(client: TestClient, headers: dict[str, str], integration: str, **body: Any) -> Any:
    payload = {
        "integration_id": integration,
        "name": "Lab servers",
        "networks": [LAB_NET],
        "excluded": [],
        "reason": "Weekly coverage of the lab servers",
        **_always(),
    } | body
    return client.post("/api/v1/scans/scopes", headers=headers, json=payload)


def _approved_scope(
    client: TestClient,
    eng: dict[str, str],
    eng2: dict[str, str],
    integration: str,
    **body: Any,
) -> str:
    proposed = _propose(client, eng, integration, **body)
    assert proposed.status_code == 202, proposed.text
    approved = client.post(f"/api/v1/approvals/{proposed.json()['id']}/approve", headers=eng2)
    assert approved.status_code == 200, approved.text
    return str(proposed.json()["payload"]["scope_id"])


def _overview(client: TestClient, headers: dict[str, str], query: str = "") -> Any:
    response = client.get(f"/api/v1/scans{query}", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _run(client: TestClient, headers: dict[str, str], scope: str, **body: Any) -> Any:
    response = client.post("/api/v1/scans/runs", headers=headers, json={"scope_id": scope, **body})
    return response


def _the_run(client: TestClient, headers: dict[str, str], run_id: str) -> Any:
    return next(r for r in _overview(client, headers)["runs"] if r["id"] == run_id)


# --- scopes: four eyes ------------------------------------------------------------------------


def test_a_scope_takes_effect_only_when_a_second_person_approves_it(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    eng2: dict[str, str],
    manager: dict[str, str],
    gvmd: FakeGmp,
) -> None:
    integration = _live(db_client, eng, gvmd)
    assert _propose(db_client, manager, integration).status_code == 403  # no scans:configure
    proposed = _propose(db_client, eng, integration, excluded=["10.20.1.1/32"], cadence_days=7)
    assert proposed.status_code == 202, proposed.text
    request = proposed.json()
    assert request["action"] == "scan.scope"
    assert request["payload"]["networks"] == [LAB_NET]
    assert request["payload"]["addresses"] == 256
    assert _overview(db_client, eng)["scopes"] == []  # nothing until approved

    mine = db_client.post(f"/api/v1/approvals/{request['id']}/approve", headers=eng)
    assert mine.status_code == 409
    assert mine.json()["error"]["code"] == "self_approval"
    approved = db_client.post(f"/api/v1/approvals/{request['id']}/approve", headers=eng2)
    assert approved.status_code == 200, approved.text

    scopes = _overview(db_client, manager)["scopes"]
    assert len(scopes) == 1
    scope = scopes[0]
    assert scope["status"] == "ACTIVE"
    assert (scope["proposed_by"], scope["approved_by"]) == ("erin@example.com", "ezra@example.com")
    assert scope["excluded"] == ["10.20.1.1/32"]
    assert scope["hours"] == "every day, 00:00 to 24:00, UTC"
    assert scope["open_now"] is True
    assert scope["cadence_days"] == 7
    activated = audit_entries(db_app, AuditAction.SCAN_SCOPE_ACTIVATED)
    assert activated[-1].details["proposed_by"] == "erin@example.com"


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ({"networks": ["8.8.8.0/24"]}, "public address"),
        ({"networks": ["127.0.0.0/8"]}, "loopback"),
        ({"networks": ["169.254.169.254/32"]}, "link-local"),
        ({"networks": ["10.0.0.0/8"]}, "at most 65,536 addresses"),
        ({"networks": ["10.20.1.5/24"]}, "host bits set"),
        ({"networks": ["0.0.0.0/0"]}, "whole internet"),
        ({"excluded": ["10.99.0.0/24"]}, "not inside the scope"),
        ({"excluded": [LAB_NET]}, "leave nothing to scan"),
        ({"timezone": "Mars/Olympus"}, "not a time zone"),
    ],
)
def test_a_scope_that_breaks_a_rule_is_refused_before_anyone_is_asked(
    db_client: TestClient,
    eng: dict[str, str],
    gvmd: FakeGmp,
    body: dict[str, Any],
    fragment: str,
) -> None:
    integration = _live(db_client, eng, gvmd, login=False)
    refused = _propose(db_client, eng, integration, **body)
    assert refused.status_code == 422, refused.text
    assert fragment in refused.json()["error"]["message"]


def test_a_change_is_a_new_scope_that_replaces_the_old_one(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    old = _approved_scope(db_client, eng, eng2, integration)
    new = _approved_scope(
        db_client, eng, eng2, integration, networks=["10.20.2.0/24"], replaces_id=old
    )
    everything = _overview(db_client, eng, "?include_retired=true")
    by_id = {s["id"]: s for s in everything["scopes"]}
    assert by_id[old]["status"] == "RETIRED"
    assert by_id[new]["status"] == "ACTIVE"
    assert by_id[new]["replaces_id"] == old
    assert by_id[old]["retired_by"] == "ezra@example.com"


def test_a_scope_cannot_change_while_a_scan_in_it_is_queued_or_running(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    old = _approved_scope(db_client, eng, eng2, integration)
    queued = _run(db_client, eng, old).json()
    assert {s["id"]: s for s in _overview(db_client, eng)["scopes"]}[old]["busy"] is True
    refused = _propose(db_client, eng, integration, networks=["10.20.2.0/24"], replaces_id=old)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "scope_busy"
    assert _tick().started == 1  # running is busy too
    refused = _propose(db_client, eng, integration, networks=["10.20.2.0/24"], replaces_id=old)
    assert refused.status_code == 409
    cancelled = db_client.post(f"/api/v1/scans/runs/{queued['id']}/cancel", headers=eng)
    assert cancelled.status_code == 200, cancelled.text
    gvmd.scanner_tasks()[0].status = "Stopped"
    _tick()
    assert _the_run(db_client, eng, queued["id"])["status"] in {"STOPPED", "CANCELLED"}
    assert {s["id"]: s for s in _overview(db_client, eng)["scopes"]}[old]["busy"] is False
    assert _approved_scope(
        db_client, eng, eng2, integration, networks=["10.20.2.0/24"], replaces_id=old
    )


def test_approving_a_change_is_refused_if_a_scan_was_queued_after_it_was_proposed(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    old = _approved_scope(db_client, eng, eng2, integration)
    proposed = _propose(db_client, eng, integration, networks=["10.20.2.0/24"], replaces_id=old)
    assert proposed.status_code == 202, proposed.text
    queued = _run(db_client, eng, old).json()
    approved = db_client.post(f"/api/v1/approvals/{proposed.json()['id']}/approve", headers=eng2)
    assert approved.status_code == 409
    assert "queued or running" in approved.json()["error"]["message"]
    scopes = {s["id"]: s for s in _overview(db_client, eng, "?include_retired=true")["scopes"]}
    assert scopes[old]["status"] == "ACTIVE"  # unchanged, and its scan still waits
    assert proposed.json()["payload"]["scope_id"] not in scopes
    assert _the_run(db_client, eng, queued["id"])["status"] == "QUEUED"


def test_retiring_is_immediate_and_cancels_what_waits(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    queued = _run(db_client, eng, scope).json()
    retired = db_client.post(
        f"/api/v1/scans/scopes/{scope}/retire", headers=eng, json={"reason": "network changing"}
    )
    assert retired.status_code == 200
    assert retired.json()["status"] == "RETIRED"
    assert _the_run(db_client, eng, queued["id"])["status"] == "CANCELLED"
    again = db_client.post(
        f"/api/v1/scans/scopes/{scope}/retire", headers=eng, json={"reason": "network changing"}
    )
    assert again.status_code == 409
    assert _run(db_client, eng, scope).status_code == 409
    assert audit_entries(db_app, AuditAction.SCAN_SCOPE_RETIRED)


# --- the database holds the line ----------------------------------------------------------------


def _app_engine() -> Engine:
    return build_engine(make_settings(), DbRole.APP)


def test_the_database_refuses_a_scope_nobody_approved(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd, login=False)
    engine = _app_engine()
    try:
        with engine.connect() as conn:
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, false)"),
                {"t": str(LAB_TENANT_ID)},
            )
            conn.execute(
                text(
                    "INSERT INTO palisade.scan_scopes (id, tenant_id, integration_id, name, "
                    "networks, excluded, days, start_minute, end_minute, timezone, status, "
                    "approval_id, proposed_by_label, approved_by_label, created_at) VALUES "
                    "(gen_random_uuid(), :t, :i, 'sneaky', '{10.0.0.0/8}', '{}', 127, 0, 1440, "
                    "'UTC', 'ACTIVE', gen_random_uuid(), 'me', 'me', now())"
                ),
                {"t": str(LAB_TENANT_ID), "i": integration},
            )
            with pytest.raises(DBAPIError, match="second person"):
                conn.commit()  # the approval is checked at commit
    finally:
        engine.dispose()


def test_a_scope_is_never_edited_and_a_scan_never_leaves_its_scope(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    engine = _app_engine()
    try:
        with engine.connect() as conn:
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, false)"),
                {"t": str(LAB_TENANT_ID)},
            )
            with pytest.raises(DBAPIError, match="never edited"):
                conn.execute(
                    text("UPDATE palisade.scan_scopes SET networks = '{10.0.0.0/8}' WHERE id = :s"),
                    {"s": scope},
                )
            conn.rollback()
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, false)"),
                {"t": str(LAB_TENANT_ID)},
            )
            with pytest.raises(DBAPIError, match="outside its scope"):
                conn.execute(
                    text(
                        "INSERT INTO palisade.scan_runs (id, tenant_id, scope_id, integration_id, "
                        "targets, status, requested_by_label, requested_at, stop_requested) "
                        "VALUES (gen_random_uuid(), :t, :s, :i, '{10.99.0.0/24}', 'QUEUED', "
                        "'me', now(), false)"
                    ),
                    {"t": str(LAB_TENANT_ID), "s": scope, "i": integration},
                )
            conn.rollback()
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, false)"),
                {"t": str(LAB_TENANT_ID)},
            )
            with pytest.raises(DBAPIError, match="permission denied"):
                conn.execute(text("DELETE FROM palisade.scan_scopes WHERE id = :s"), {"s": scope})
    finally:
        engine.dispose()


# --- scans: the worker runs them ---------------------------------------------------------------


def test_a_scan_runs_with_the_scan_only_login_and_its_report_is_read_by_the_observer(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    eng2: dict[str, str],
    manager: dict[str, str],
    gvmd: FakeGmp,
) -> None:
    gvmd.scan_results = {HOST: [result(HOST, [CVE], port="22/tcp", severity=8.1)]}
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration, excluded=["10.20.1.1/32"])
    queued = _run(db_client, manager, scope, targets=[f"{HOST}/32"], reason="verify the fix")
    assert queued.status_code == 201, queued.text
    run = queued.json()
    assert (run["status"], run["targets"]) == ("QUEUED", [f"{HOST}/32"])
    again = _run(db_client, eng, scope, targets=[f"{HOST}/32"])
    assert again.status_code == 409  # the same scan is already waiting

    started = _tick()
    assert started.started == 1, started
    scans = gvmd.scanner_tasks()
    assert len(scans) == 1
    assert scans[0].observers == {"palisade"}  # named afterwards: create_task ignores observers
    assert scans[0].name.startswith("Palisade Lab servers: ")
    assert gvmd.targets[scans[0].target_id or ""].exclude == ["10.20.1.1/32"]
    assert _the_run(db_client, eng, run["id"])["status"] == "RUNNING"

    _tick()  # Running
    _tick()  # Running
    finished = _tick()  # Done
    assert finished.finished == 1, finished
    done = _the_run(db_client, eng, run["id"])
    assert (done["status"], done["progress"]) == ("DONE", 100)

    _sync(db_client, eng, integration)  # the Observer reads the report, as for any scan
    found = db_client.get(f"/api/v1/vulnerabilities?cve={CVE}", headers=eng).json()
    assert found["total"] == 1
    actions = [e.action for e in audit_entries(db_app) if e.action.startswith("scan.")]
    assert actions.count("scan.started") == 1
    assert actions.count("scan.finished") == 1
    assert "scan.requested" in actions


def test_the_api_cannot_open_the_scan_login(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp, migrator_engine: Engine
) -> None:
    integration = _live(db_client, eng, gvmd)
    listed = db_client.get(f"/api/v1/integrations/{integration}", headers=eng).json()
    assert listed["scan_login_set"] is True
    assert "scan_credential" not in str(listed)
    with pytest.raises(CredentialError):
        ScanBox(make_settings())  # the API's settings hold no scan key
    with migrator_engine.connect() as conn:
        sealed = conn.execute(
            text("SELECT scan_credential_sealed FROM palisade.integrations WHERE id = :i"),
            {"i": integration},
        ).scalar_one()
    with pytest.raises(CredentialError):
        SecretBox(make_settings()).open(
            sealed, integration_id=uuid.UUID(integration), tenant_id=LAB_TENANT_ID
        )


def test_the_reading_login_is_refused_as_the_scan_login(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    _live(db_client, eng, gvmd, login=False)
    out = io.StringIO()
    code = cli.main(
        ["set-scan-login", "--tenant", "lab", "--integration", "Greenbone lab"],
        settings=worker_settings(),
        out=out,
        stdin=io.StringIO(gvmd.login("palisade") + "\n"),
    )
    assert code == 2
    assert "reading (Observer) account" in out.getvalue()


def test_an_administrator_login_is_never_used_to_scan(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd, login=False)
    _set_scan_login("Greenbone lab", gvmd.login("admin"))
    scope = _approved_scope(db_client, eng, eng2, integration)
    run = _run(db_client, eng, scope).json()
    failed = _tick()
    assert failed.failed == 1
    detail = _the_run(db_client, eng, run["id"])
    assert detail["status"] == "FAILED"
    assert "administrator" in detail["detail"]
    assert gvmd.scanner_tasks() == []


def test_the_observer_login_cannot_start_a_scan_in_greenbone(gvmd: FakeGmp) -> None:
    from app.integrations.gmp import GmpConnection, GmpError, GmpScanner
    from app.integrations.probe import parse_target
    from app.integrations.safe_http import Tls

    target = parse_target(gvmd.url, allow_http=False, default_port=9390)
    connection = GmpConnection(
        target,
        tls=Tls(verify=False, pin_sha256=gvmd.sha256),
        timeout_seconds=5,
        allow_loopback=True,
    )
    with connection, pytest.raises(GmpError, match="create_target"):
        GmpScanner(connection, gvmd.login("palisade")).create_target(
            "x", ["10.0.0.1"], [], "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
        )


def test_without_the_key_or_the_login_a_scan_waits_and_says_why(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd, login=False)
    scope = _approved_scope(db_client, eng, eng2, integration)
    run = _run(db_client, eng, scope).json()
    _tick(make_settings())  # no scan key
    assert "no scan key" in _the_run(db_client, eng, run["id"])["detail"]
    _tick()  # the key, but no login
    waiting = _the_run(db_client, eng, run["id"])
    assert waiting["status"] == "QUEUED"
    assert "no scan login" in waiting["detail"]
    _set_scan_login("Greenbone lab", gvmd.login("palisade-scanner"))
    assert _tick().started == 1


def test_a_scan_waits_for_its_hours_and_stops_when_they_end(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    eng2: dict[str, str],
    gvmd: FakeGmp,
    migrator_engine: Engine,
) -> None:
    now = datetime.now(UTC)
    later = (now.hour * 60 + now.minute + 120) % 1440
    integration = _live(db_client, eng, gvmd)
    closed = {"start_minute": later, "end_minute": (later + 60) % 1440 or 1440}
    scope = _approved_scope(db_client, eng, eng2, integration, **closed)
    run = _run(db_client, eng, scope).json()
    assert _tick().started == 0
    waiting = _the_run(db_client, eng, run["id"])
    assert waiting["status"] == "QUEUED"
    assert "waiting for the scope's hours" in waiting["detail"]

    # Open the hours by starting the scan as if it were inside them, then close them again.
    open_scope = _approved_scope(
        db_client, eng, eng2, integration, name="Always", networks=["10.20.3.0/24"]
    )
    running = _run(db_client, eng, open_scope).json()
    assert _tick().started == 1
    with migrator_engine.begin() as conn:
        conn.execute(text("ALTER TABLE palisade.scan_scopes DISABLE TRIGGER scan_scopes_guard"))
        conn.execute(
            text(
                "UPDATE palisade.scan_scopes SET start_minute = :s, end_minute = :e WHERE id = :i"
            ),
            {"s": closed["start_minute"], "e": closed["end_minute"], "i": open_scope},
        )
        conn.execute(text("ALTER TABLE palisade.scan_scopes ENABLE TRIGGER scan_scopes_guard"))
    assert _tick().stopped == 1
    stopped = _the_run(db_client, eng, running["id"])
    assert (stopped["status"], stopped["detail"]) == ("STOPPED", "stopped: the scope's hours ended")
    assert gvmd.scanner_tasks()[0].status == "Stopped"


def test_cancelling_a_queued_scan_and_stopping_a_running_one(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    first = _run(db_client, eng, scope, targets=["10.20.1.10/32"]).json()
    second = _run(db_client, eng, scope, targets=["10.20.1.11/32"]).json()
    assert _tick().started == 1  # one at a time per Greenbone
    assert "another scan is running" in _the_run(db_client, eng, second["id"])["detail"]

    cancelled = db_client.post(f"/api/v1/scans/runs/{second['id']}/cancel", headers=eng)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "CANCELLED"
    stopping = db_client.post(f"/api/v1/scans/runs/{first['id']}/cancel", headers=eng)
    assert stopping.status_code == 200
    assert stopping.json()["stop_requested"] is True
    assert (
        db_client.post(f"/api/v1/scans/runs/{first['id']}/cancel", headers=eng).status_code == 409
    )
    assert _tick().stopped == 1
    assert _the_run(db_client, eng, first["id"])["stopped_by"] == "erin@example.com"
    gone = db_client.post(f"/api/v1/scans/runs/{second['id']}/cancel", headers=eng)
    assert gone.status_code == 409


def test_targets_must_lie_inside_the_scope(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    outside = _run(db_client, eng, scope, targets=["10.20.2.5/32"])
    assert outside.status_code == 422
    assert "outside this scope" in outside.json()["error"]["message"]


def test_a_simulated_greenbone_scans_without_touching_a_network(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str]
) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "openvas", "name": "Demo Greenbone", "mode": "SIMULATED"},
    )
    integration = created.json()["id"]
    scope = _approved_scope(db_client, eng, eng2, integration)
    assert _overview(db_client, eng)["scopes"][0]["simulated"] is True
    run = _run(db_client, eng, scope).json()
    assert _tick(make_settings()).started == 1  # no key needed: nothing is signed in to
    assert _tick(make_settings()).finished == 1
    assert _the_run(db_client, eng, run["id"])["status"] == "DONE"


def test_a_scope_with_a_cadence_queues_its_own_scans(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    _approved_scope(db_client, eng, eng2, integration, cadence_days=7)
    first = _tick()
    assert (first.queued, first.started) == (1, 1)
    runs = _overview(db_client, eng)["runs"]
    assert runs[0]["requested_by"] == "scheduler"
    nxt = datetime.fromisoformat(_overview(db_client, eng)["scopes"][0]["next_run_at"])
    assert nxt > datetime.now(UTC) + timedelta(days=6)
    assert _tick().queued == 0  # not again until the next is due


def test_who_can_see_and_do_what(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    analyst = _headers(db_app, "ana@example.com", Role.SECURITY_ANALYST)
    auditor = _headers(db_app, "aud@example.com", Role.AUDITOR)
    assert db_client.get("/api/v1/scans", headers=auditor).status_code == 200
    assert _run(db_client, analyst, scope).status_code == 403
    assert _run(db_client, auditor, scope).status_code == 403
    retire = db_client.post(
        f"/api/v1/scans/scopes/{scope}/retire", headers=analyst, json={"reason": "nope nope"}
    )
    assert retire.status_code == 403


def test_when_greenbone_refuses_the_scan_fails_and_says_why(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    run = _run(db_client, eng, scope).json()
    gvmd.refuse = "create_task"
    assert _tick().failed == 1
    failed = _the_run(db_client, eng, run["id"])
    assert failed["status"] == "FAILED"
    assert "create_task" in failed["detail"]
    assert audit_entries(db_app, AuditAction.SCAN_FAILED)


def test_a_scan_fails_and_says_what_to_do_when_the_feed_is_hidden_from_the_scan_account(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    # Seen on a real gvmd 26.45: the role could call get_port_lists, but the feed's port list
    # belongs to the feed's owner and was not shared with the role, so create_target found none.
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    run = _run(db_client, eng, scope).json()
    gvmd.feed_shared_with = set()
    assert _tick().failed == 1
    failed = _the_run(db_client, eng, run["id"])
    assert failed["status"] == "FAILED"
    assert "Failed to find port_list" in failed["detail"]
    assert "run make greenbone again" in failed["detail"]
    assert not gvmd.targets  # nothing was created in Greenbone
    assert audit_entries(db_app, AuditAction.SCAN_FAILED)


def test_a_scan_survives_greenbone_being_unreachable_and_notes_an_interruption(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _live(db_client, eng, gvmd)
    scope = _approved_scope(db_client, eng, eng2, integration)
    run = _run(db_client, eng, scope).json()
    assert _tick().started == 1
    gvmd.garbage = b"<<not xml"
    _tick()
    following = _the_run(db_client, eng, run["id"])
    assert following["status"] == "RUNNING"
    assert "could not reach Greenbone" in following["detail"]
    gvmd.garbage = None
    gvmd.scanner_tasks()[0].status = "Interrupted"
    assert _tick().stopped == 1
    assert _the_run(db_client, eng, run["id"])["detail"] == "Greenbone reports the scan Interrupted"


def test_scan_login_names_the_greenbone_integrations_when_the_name_is_wrong(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    _live(db_client, eng, gvmd, login=False)
    out = io.StringIO()
    code = cli.main(
        ["set-scan-login", "--tenant", "lab", "--integration", "Greenbone"],
        settings=worker_settings(),
        out=out,
        stdin=io.StringIO(gvmd.login("palisade-scanner") + "\n"),
    )
    assert code == 2
    assert "Its Greenbone integrations: 'Greenbone lab'" in out.getvalue()
