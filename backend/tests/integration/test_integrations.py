"""The integration registry (ADR-0006): credentials, addresses, health, provenance, four eyes."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app.core.config import DbRole
from app.core.errors import ApiError
from app.db.session import build_engine
from app.integrations.catalog import CONNECTORS
from app.main import create_app
from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role, User
from app.services.audit import AuditAction
from app.services.integrations import IntegrationService
from tests.conftest import TEST_ORIGIN, _truncate_all, make_settings
from tests.helpers import audit_entries, bearer, create_tenant, create_user, session_token

pytestmark = [pytest.mark.security, pytest.mark.db]


def _member(
    app: FastAPI,
    email: str,
    role: Role = Role.SECURITY_ENGINEER,
    tenant_id: uuid.UUID = LAB_TENANT_ID,
) -> tuple[User, dict[str, str]]:
    user = create_user(
        app, email, role=role, tenant_id=tenant_id, mfa_enabled=True, mfa_secret=b"x"
    )
    return user, bearer(session_token(app, user))


@pytest.fixture
def eng(db_app: FastAPI) -> dict[str, str]:
    return _member(db_app, "erin@example.com")[1]


@pytest.fixture
def eng2(db_app: FastAPI) -> dict[str, str]:
    return _member(db_app, "eli@example.com")[1]


TOOL_REQUESTS: list[dict[str, str]] = []


@pytest.fixture
def tool() -> Iterator[str]:
    """A stand-in for a tool's API on loopback (allowed outside deployed environments)."""
    seen = TOOL_REQUESTS
    seen.clear()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(401)  # like the Wazuh API without a token
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = False  # joined on close, so none outlives the test (see test_probe)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join()


def _create(client: TestClient, headers: dict[str, str], **fields: object):  # type: ignore[no-untyped-def]
    body: dict[str, object] = {"connector": "wazuh", "name": "Wazuh lab", "mode": "LIVE"}
    body.update(fields)
    return client.post("/api/v1/integrations", headers=headers, json=body)


# --- The catalog -----------------------------------------------------------------------------


def test_the_catalog_lists_the_free_tools(db_client: TestClient, eng: dict[str, str]) -> None:
    items = db_client.get("/api/v1/integrations/connectors", headers=eng).json()["items"]
    keys = {i["key"] for i in items}
    assert {
        "wazuh",
        "velociraptor",
        "fleet",
        "meshcentral",
        "suricata",
        "zeek",
        "openvas",
        "nuclei",
    } <= keys
    nessus = next(i for i in items if i["key"] == "nessus_essentials")
    assert (nessus["open_source"], nessus["ingestion"]) == (False, "import")
    assert set(CONNECTORS) == keys


# --- Credentials -----------------------------------------------------------------------------


def test_credentials_are_write_only(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], migrator_engine: Engine, tool: str
) -> None:
    created = _create(db_client, eng, base_url=tool, credential="palisade:wazuh-wui-Secret#42")
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["credential_set"] is True
    assert body["credential_fingerprint"].startswith("hmac:")
    assert "wazuh-wui-Secret#42" not in created.text
    assert body["data_provenance"] == "LIVE"

    listed = db_client.get("/api/v1/integrations", headers=eng)
    assert "wazuh-wui-Secret#42" not in listed.text
    with migrator_engine.connect() as conn:
        sealed = conn.execute(
            text("SELECT credential_sealed FROM palisade.integrations")
        ).scalar_one()
    assert b"wazuh-wui-Secret#42" not in bytes(sealed)
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_CREATED)
    assert "Secret#42" not in str(entry.details)
    assert entry.details["fingerprint"] == body["credential_fingerprint"]


def test_rotating_a_credential_is_audited_by_fingerprint(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], tool: str
) -> None:
    created = _create(db_client, eng, base_url=tool, credential="palisade:first-one").json()
    rotated = db_client.put(
        f"/api/v1/integrations/{created['id']}/credential",
        headers=eng,
        json={"credential": "palisade:second-one"},
    ).json()
    assert rotated["credential_fingerprint"] != created["credential_fingerprint"]
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_CREDENTIAL_SET)
    assert entry.details["replaced"] == created["credential_fingerprint"]
    assert "second-one" not in str(entry.details)


def test_changing_the_address_destroys_the_credential(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], tool: str
) -> None:
    """A credential is never sent to a server it was not issued for."""
    created = _create(
        db_client, eng, base_url=tool, credential="palisade:issued-for-the-old-server"
    ).json()
    moved = db_client.patch(
        f"/api/v1/integrations/{created['id']}",
        headers=eng,
        json={"base_url": "https://attacker.example"},
    ).json()
    assert moved["credential_set"] is False
    assert moved["base_url"] == "https://attacker.example"
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_UPDATED)
    assert entry.details["stored_access_wiped"] is True


@pytest.mark.parametrize("connector", ["nessus_essentials", "suricata"])
def test_connectors_without_a_stored_credential_refuse_one(
    db_client: TestClient, eng: dict[str, str], connector: str
) -> None:
    refused = _create(db_client, eng, connector=connector, name=connector, credential="x")
    assert refused.status_code == 422
    assert refused.json()["error"]["code"] == "credential_not_used"


# --- Addresses -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fields", "code"),
    [
        ({}, "address_required"),
        ({"base_url": "ftp://wazuh.lab"}, "invalid_address"),
        ({"base_url": "https://u:p@wazuh.lab"}, "invalid_address"),
        ({"base_url": "https://wazuh.lab/admin"}, "invalid_address"),
        ({"connector": "zeek", "base_url": "https://zeek.lab"}, "address_not_used"),
        ({"connector": "no-such-tool"}, "unknown_connector"),
    ],
)
def test_addresses_are_validated(
    db_client: TestClient, eng: dict[str, str], fields: dict[str, object], code: str
) -> None:
    refused = _create(db_client, eng, **fields)
    assert refused.status_code == 422, refused.text
    assert refused.json()["error"]["code"] == code


def test_tls_verification_cannot_be_turned_off_when_deployed() -> None:
    deployed = SimpleNamespace(is_deployed=True)
    service = IntegrationService(db=None, settings=deployed, ctx=None, box=None)  # type: ignore[arg-type]
    with pytest.raises(ApiError) as caught:
        service._check_tls(False)
    assert caught.value.code == "tls_required"


def test_deployed_environments_refuse_plain_http() -> None:
    deployed = SimpleNamespace(is_deployed=True)
    service = IntegrationService(db=None, settings=deployed, ctx=None, box=None)  # type: ignore[arg-type]
    with pytest.raises(ApiError) as caught:
        service._target("http://wazuh.lab", CONNECTORS["wazuh"])
    assert caught.value.code == "invalid_address"
    assert service._target("https://wazuh.lab", CONNECTORS["wazuh"]).scheme == "https"


def test_names_are_unique_within_a_tenant_only(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], migrator_engine: Engine, tool: str
) -> None:
    assert _create(db_client, eng, base_url=tool).status_code == 201
    assert _create(db_client, eng, base_url=tool).json()["error"]["code"] == "name_in_use"
    other = create_tenant(migrator_engine, "other")
    _, other_eng = _member(db_app, "olga@example.com", tenant_id=other)
    assert _create(db_client, other_eng, base_url=tool).status_code == 201


# --- Health and provenance -------------------------------------------------------------------


def test_a_live_probe_is_labelled_live_and_sends_no_credential(
    db_client: TestClient, eng: dict[str, str], tool: str
) -> None:
    integration = _create(db_client, eng, base_url=tool, credential="palisade:never-sent").json()
    check = db_client.post(f"/api/v1/integrations/{integration['id']}/health-check", headers=eng)
    assert check.status_code == 200, check.text
    body = check.json()
    assert body["outcome"] == "HEALTHY"
    assert body["status_code"] == 401
    assert (body["provenance"], body["source_integration_id"]) == ("LIVE", integration["id"])
    assert TOOL_REQUESTS
    assert all("authorization" not in h for h in TOOL_REQUESTS)

    after = db_client.get(f"/api/v1/integrations/{integration['id']}", headers=eng).json()
    assert after["health"] == "HEALTHY"
    history = db_client.get(
        f"/api/v1/integrations/{integration['id']}/health-checks", headers=eng
    ).json()["items"]
    assert [h["id"] for h in history] == [body["id"]]


def test_a_simulated_integration_never_touches_the_network(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str]
) -> None:
    integration = _create(db_client, eng, name="Demo Wazuh", mode="SIMULATED").json()
    assert integration["data_provenance"] == "SIMULATED"
    check = db_client.post(
        f"/api/v1/integrations/{integration['id']}/health-check", headers=eng
    ).json()
    assert check["provenance"] == "SIMULATED"
    assert check["source_integration_id"] is None
    assert "no network call" in check["detail"]


def test_a_probe_to_the_metadata_service_is_refused_and_audited(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str]
) -> None:
    integration = _create(db_client, eng, base_url="http://169.254.169.254").json()
    check = db_client.post(
        f"/api/v1/integrations/{integration['id']}/health-check", headers=eng
    ).json()
    assert check["outcome"] == "DOWN"
    assert check["detail"].startswith("refused")
    (blocked,) = audit_entries(db_app, AuditAction.INTEGRATION_PROBE_BLOCKED)
    assert blocked.result.value == "denied"


def test_push_connectors_get_their_health_from_data(
    db_client: TestClient, eng: dict[str, str]
) -> None:
    integration = _create(db_client, eng, connector="suricata", name="Suricata").json()
    check = db_client.post(f"/api/v1/integrations/{integration['id']}/health-check", headers=eng)
    assert check.status_code == 409
    assert check.json()["error"]["code"] == "health_from_data"


def test_probes_have_their_own_budget(migrator_engine: Engine) -> None:
    app = create_app(make_settings(rate_limit_probes_per_user=3))
    try:
        _, headers = _member(app, "erin@example.com")
        with TestClient(
            app, base_url="https://testserver", headers={"Origin": TEST_ORIGIN}
        ) as client:
            integration = _create(client, headers, name="Sim", mode="SIMULATED").json()
            url = f"/api/v1/integrations/{integration['id']}/health-check"
            statuses = [client.post(url, headers=headers).status_code for _ in range(5)]
        assert statuses == [200, 200, 200, 429, 429]
    finally:
        app.state.engine.dispose()
        _truncate_all(migrator_engine)


# --- Four eyes for blinding the monitoring ---------------------------------------------------


def test_pausing_a_live_tool_needs_a_second_engineer(
    db_client: TestClient, eng: dict[str, str], eng2: dict[str, str], tool: str
) -> None:
    integration = _create(db_client, eng, base_url=tool).json()
    url = f"/api/v1/integrations/{integration['id']}"
    asked = db_client.patch(url, headers=eng, json={"status": "PAUSED", "reason": "maintenance"})
    assert asked.status_code == 202
    assert asked.json()["action"] == "integration.pause"
    assert db_client.get(url, headers=eng).json()["status"] == "ACTIVE"

    request_id = asked.json()["id"]
    own = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=eng)
    assert own.json()["error"]["code"] == "self_approval"
    approved = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=eng2)
    assert approved.status_code == 200, approved.text
    assert db_client.get(url, headers=eng).json()["status"] == "PAUSED"

    probe = db_client.post(f"{url}/health-check", headers=eng)
    assert probe.json()["error"]["code"] == "not_active"
    resumed = db_client.patch(url, headers=eng, json={"status": "ACTIVE"})
    assert (resumed.status_code, resumed.json()["status"]) == (200, "ACTIVE")


def test_disconnecting_a_live_tool_needs_a_second_engineer_and_destroys_the_credential(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    eng2: dict[str, str],
    migrator_engine: Engine,
    tool: str,
) -> None:
    integration = _create(db_client, eng, base_url=tool, credential="palisade:destroy-me").json()
    url = f"/api/v1/integrations/{integration['id']}"
    asked = db_client.post(f"{url}/disconnect", headers=eng, json={"reason": "replaced"})
    assert asked.status_code == 202
    db_client.post(f"/api/v1/approvals/{asked.json()['id']}/approve", headers=eng2)

    after = db_client.get(url, headers=eng).json()
    assert (after["status"], after["credential_set"]) == ("DISCONNECTED", False)
    with migrator_engine.connect() as conn:
        sealed = conn.execute(text("SELECT credential_sealed FROM palisade.integrations")).scalar()
    assert sealed is None
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_DISCONNECTED)
    assert entry.details["approval_id"] == asked.json()["id"]
    final = db_client.patch(url, headers=eng, json={"name": "back"})
    assert final.json()["error"]["code"] == "disconnected"


def test_simulated_integrations_change_at_once(db_client: TestClient, eng: dict[str, str]) -> None:
    integration = _create(db_client, eng, name="Demo", mode="SIMULATED").json()
    url = f"/api/v1/integrations/{integration['id']}"
    assert db_client.patch(url, headers=eng, json={"status": "PAUSED"}).json()["status"] == "PAUSED"
    assert db_client.post(f"{url}/disconnect", headers=eng).json()["status"] == "DISCONNECTED"


def test_administrators_see_integrations_but_cannot_decide_tool_requests(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], tool: str
) -> None:
    integration = _create(db_client, eng, base_url=tool).json()
    asked = db_client.post(f"/api/v1/integrations/{integration['id']}/disconnect", headers=eng)
    _, admin = _member(db_app, "ada@example.com", Role.ADMINISTRATOR)
    assert db_client.get("/api/v1/integrations", headers=admin).status_code == 200
    refused = db_client.post(f"/api/v1/approvals/{asked.json()['id']}/approve", headers=admin)
    assert refused.status_code == 404


# --- Tenancy, all the way down ---------------------------------------------------------------


def test_another_tenant_cannot_see_an_integration(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], migrator_engine: Engine, tool: str
) -> None:
    integration = _create(db_client, eng, base_url=tool).json()
    other = create_tenant(migrator_engine, "other")
    _, outsider = _member(db_app, "olga@example.com", tenant_id=other)
    assert db_client.get("/api/v1/integrations", headers=outsider).json()["items"] == []
    url = f"/api/v1/integrations/{integration['id']}"
    assert db_client.get(url, headers=outsider).status_code == 404
    assert db_client.post(f"{url}/health-check", headers=outsider).status_code == 404


def _as_app(tenant: uuid.UUID, statement: str, params: dict[str, object]) -> None:
    engine = build_engine(make_settings(), DbRole.APP)
    try:
        with engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, true)"), {"t": str(tenant)}
            )
            conn.execute(text(statement), params)
    finally:
        engine.dispose()


def test_a_row_cannot_point_at_another_tenants_integration(
    db_client: TestClient, eng: dict[str, str], migrator_engine: Engine, tool: str
) -> None:
    """Foreign keys bypass row-level security; the composite (tenant_id, id) key does not."""
    victim = _create(db_client, eng, base_url=tool).json()["id"]
    attacker = create_tenant(migrator_engine, "attacker")
    with pytest.raises(DBAPIError, match="foreign key"):
        _as_app(
            attacker,
            "INSERT INTO palisade.integration_health_checks (id, tenant_id, integration_id, "
            "outcome, detail, checked_at, provenance, source_integration_id, observed_at) VALUES "
            "(gen_random_uuid(), :t, :victim, 'HEALTHY', 'x', now(), 'LIVE', :victim, now())",
            {"t": attacker, "victim": victim},
        )


def test_the_database_refuses_a_false_provenance_label(
    db_client: TestClient, eng: dict[str, str], tool: str
) -> None:
    integration = _create(db_client, eng, base_url=tool).json()["id"]
    with pytest.raises(DBAPIError, match="provenance_label"):
        _as_app(
            LAB_TENANT_ID,
            "INSERT INTO palisade.integration_health_checks (id, tenant_id, integration_id, "
            "outcome, detail, checked_at, provenance, source_integration_id, observed_at) VALUES "
            "(gen_random_uuid(), :t, :i, 'HEALTHY', 'x', now(), 'SIMULATED', :i, now())",
            {"t": LAB_TENANT_ID, "i": integration},
        )


def test_health_history_is_append_only(db_client: TestClient, eng: dict[str, str]) -> None:
    integration = _create(db_client, eng, name="Sim", mode="SIMULATED").json()["id"]
    db_client.post(f"/api/v1/integrations/{integration}/health-check", headers=eng)
    for statement in (
        "UPDATE palisade.integration_health_checks SET outcome = 'DOWN'",
        "DELETE FROM palisade.integration_health_checks",
        "DELETE FROM palisade.integrations",
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            _as_app(LAB_TENANT_ID, statement, {})
