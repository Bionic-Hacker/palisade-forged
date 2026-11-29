"""The Wazuh connector end to end (ADR-0009): pin the certificate, sign in, sync agents into Assets.

Against a stand-in Wazuh over real TLS with a self-signed certificate, the way a lab Wazuh runs.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app.core.config import DbRole
from app.db.session import build_engine
from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.services.audit import AuditAction
from tests.conftest import make_settings
from tests.fake_wazuh import FakeWazuh, agent, running_fake_wazuh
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
    with running_fake_wazuh() as server:
        server.agents = [
            agent("000", "wazuh.manager", lastKeepAlive="9999-12-31T23:59:59+00:00"),
            agent("001", "dc01.corp.example", group=["default", "domain-controllers"]),
            agent("002", "ws-finance-07", "disconnected"),
        ]
        yield server


def _create(client: TestClient, headers: dict[str, str], server: FakeWazuh, **extra: object):  # type: ignore[no-untyped-def]
    body = {
        "connector": "wazuh",
        "name": "Wazuh lab",
        "mode": "LIVE",
        "base_url": server.url,
        "verify_tls": False,
        "credential": server.login,
        **extra,
    }
    response = client.post("/api/v1/integrations", headers=headers, json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _pinned(client: TestClient, headers: dict[str, str], server: FakeWazuh) -> str:
    integration = _create(client, headers, server)
    seen = client.post(f"/api/v1/integrations/{integration['id']}/tls/inspect", headers=headers)
    pinned = client.put(
        f"/api/v1/integrations/{integration['id']}/tls/pin",
        headers=headers,
        json={"sha256": seen.json()["sha256"]},
    )
    assert pinned.status_code == 200, pinned.text
    return str(integration["id"])


# --- Trusting the server ---------------------------------------------------------------------


def test_until_pinned_the_login_is_never_sent(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration = _create(db_client, eng, wazuh)
    assert (integration["tls_trusted"], integration["tls_pin"]) == (False, None)

    health = db_client.post(f"/api/v1/integrations/{integration['id']}/health-check", headers=eng)
    assert health.json()["outcome"] == "HEALTHY"
    assert "reachable only: pin the server's certificate to sign in" in health.json()["detail"]
    sync = db_client.post(f"/api/v1/integrations/{integration['id']}/sync", headers=eng)
    assert sync.status_code == 409
    assert sync.json()["error"]["code"] == "cannot_sign_in"
    # The stand-in saw one unauthenticated GET, and never an Authorization header.
    assert wazuh.authorizations() == [""]


def test_the_certificate_is_shown_for_comparison_then_pinned_and_audited(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration = _create(db_client, eng, wazuh)
    base = f"/api/v1/integrations/{integration['id']}"
    seen = db_client.post(f"{base}/tls/inspect", headers=eng).json()
    assert seen["sha256"].replace(":", "").lower() == wazuh.sha256
    assert (seen["subject"], seen["self_signed"], seen["matches_pin"]) == (
        "wazuh.manager",
        True,
        None,
    )

    pinned = db_client.put(f"{base}/tls/pin", headers=eng, json={"sha256": seen["sha256"]}).json()
    assert pinned["tls_trusted"] is True
    assert pinned["tls_pin"] == seen["sha256"]
    assert db_client.post(f"{base}/tls/inspect", headers=eng).json()["matches_pin"] is True
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_TLS_PINNED)
    assert entry.details is not None
    assert entry.details["sha256"] == seen["sha256"]
    assert entry.details["subject"] == "wazuh.manager"


def test_a_fingerprint_the_server_does_not_present_is_refused(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration = _create(db_client, eng, wazuh)
    base = f"/api/v1/integrations/{integration['id']}"
    wrong = db_client.put(f"{base}/tls/pin", headers=eng, json={"sha256": "ab" * 32})
    assert (wrong.status_code, wrong.json()["error"]["code"]) == (409, "fingerprint_mismatch")
    garbled = db_client.put(f"{base}/tls/pin", headers=eng, json={"sha256": "zz" * 32})
    assert (garbled.status_code, garbled.json()["error"]["code"]) == (422, "invalid_fingerprint")
    assert db_client.get(base, headers=eng).json()["tls_pin"] is None


def test_a_server_whose_certificate_changes_is_not_trusted(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    # The same address now answered by a different server (a new certificate).
    with running_fake_wazuh() as impostor:
        db_client.patch(
            f"/api/v1/integrations/{integration_id}", headers=eng, json={"name": "renamed"}
        )
        moved = db_client.patch(
            f"/api/v1/integrations/{integration_id}", headers=eng, json={"base_url": impostor.url}
        ).json()
        # A new address forgets the pin and the login together.
        assert (moved["tls_pin"], moved["credential_set"]) == (None, False)
        assert impostor.authorizations() == []


def test_with_the_pin_the_health_check_signs_in(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    health = db_client.post(f"/api/v1/integrations/{integration_id}/health-check", headers=eng)
    assert health.json()["outcome"] == "HEALTHY"
    assert health.json()["detail"] == (
        "signed in as palisade: Wazuh 4.14.11 on wazuh.manager, 2 of 3 agents active "
        "(plus the manager)"
    )
    assert health.json()["provenance"] == "LIVE"


def test_a_refused_login_degrades_health_and_fails_the_sync(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    wazuh.password = "rotated-on-the-wazuh-side"  # nosec B105
    health = db_client.post(f"/api/v1/integrations/{integration_id}/health-check", headers=eng)
    assert (health.json()["outcome"], health.json()["detail"]) == (
        "DEGRADED",
        "Wazuh refused the stored login",
    )
    sync = db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=eng)
    assert (sync.status_code, sync.json()["error"]["code"]) == (502, "sync_failed")
    after = db_client.get(f"/api/v1/integrations/{integration_id}", headers=eng).json()
    assert after["sync_detail"] == "failed: Wazuh refused the stored login"
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_SYNCED)
    assert entry.result == "failure"


def test_logins_must_be_username_and_password(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    response = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh", "name": "x", "base_url": wazuh.url, "credential": "only"},
    )
    assert response.json()["error"]["code"] == "invalid_credential_format"


# --- Syncing assets --------------------------------------------------------------------------


def test_a_sync_brings_agents_into_assets_labelled_live(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    sync = db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=eng).json()
    assert (sync["provenance"], sync["total"], sync["created"]) == ("LIVE", 3, 3)

    assets = db_client.get("/api/v1/assets", headers=eng).json()
    assert assets["counts"] == {
        "total": 3,
        "active": 2,
        "disconnected": 1,
        "never_connected": 0,
        "other": 0,
        "removed": 0,
    }
    dc = next(a for a in assets["items"] if a["hostname"] == "dc01.corp.example")
    assert dc["provenance"] == "LIVE"
    assert (dc["integration_id"], dc["integration_name"], dc["connector"]) == (
        integration_id,
        "Wazuh lab",
        "wazuh",
    )
    assert (dc["source_ref"], dc["groups"], dc["os_name"]) == (
        "001",
        ["default", "domain-controllers"],
        "Ubuntu",
    )
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_SYNCED)
    assert entry.details is not None
    assert (entry.details["total"], entry.details["created"]) == (3, 3)
    integration = db_client.get(f"/api/v1/integrations/{integration_id}", headers=eng).json()
    assert integration["sync_detail"] == "3 hosts: 3 new, 0 changed, 0 removed, 0 back"


def test_later_syncs_record_changes_and_never_delete(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    sync = f"/api/v1/integrations/{integration_id}/sync"
    db_client.post(sync, headers=eng)

    wazuh.agents[2]["status"] = "active"  # ws-finance-07 reconnects
    removed = wazuh.agents.pop(1)  # dc01 is removed from Wazuh
    wazuh.agents.append(agent("003", "web01"))
    second = db_client.post(sync, headers=eng).json()
    assert {k: second[k] for k in ("created", "updated", "unchanged", "removed", "restored")} == {
        "created": 1,
        "updated": 1,
        "unchanged": 1,
        "removed": 1,
        "restored": 0,
    }
    present = db_client.get("/api/v1/assets", headers=eng).json()
    assert sorted(a["hostname"] for a in present["items"]) == [
        "wazuh.manager",
        "web01",
        "ws-finance-07",
    ]
    assert present["counts"]["removed"] == 1
    everything = db_client.get("/api/v1/assets?include_removed=true", headers=eng).json()
    gone = next(a for a in everything["items"] if a["hostname"] == "dc01.corp.example")
    assert gone["removed_at"] is not None

    wazuh.agents.append(removed)  # dc01 comes back
    third = db_client.post(sync, headers=eng).json()
    assert (third["restored"], third["removed"]) == (1, 0)
    assert db_client.get("/api/v1/assets", headers=eng).json()["total"] == 4


def test_the_inventory_can_be_searched_and_filtered(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=eng)
    get = lambda q: db_client.get(f"/api/v1/assets?{q}", headers=eng).json()  # noqa: E731
    assert [a["hostname"] for a in get("q=finance")["items"]] == ["ws-finance-07"]
    assert [a["hostname"] for a in get("q=10.0.0.11")["items"]] == ["dc01.corp.example"]
    assert get("q=%25")["total"] == 0  # a literal %, not a wildcard
    assert [a["hostname"] for a in get("status=disconnected")["items"]] == ["ws-finance-07"]
    assert get("provenance=SIMULATED")["total"] == 0
    first_page = get("limit=1")
    assert first_page["total"] == 3
    assert len(first_page["items"]) == 1
    one = get("q=dc01")["items"][0]
    assert db_client.get(f"/api/v1/assets/{one['id']}", headers=eng).json() == one
    assert db_client.get(f"/api/v1/assets/{uuid.uuid4()}", headers=eng).status_code == 404


def test_a_simulated_wazuh_syncs_labelled_simulated_with_no_network(
    db_client: TestClient, eng: dict[str, str]
) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh", "name": "Demo Wazuh", "mode": "SIMULATED"},
    ).json()
    sync = db_client.post(f"/api/v1/integrations/{created['id']}/sync", headers=eng).json()
    assert (sync["provenance"], sync["total"]) == ("SIMULATED", 6)
    assets = db_client.get("/api/v1/assets", headers=eng).json()["items"]
    assert {a["provenance"] for a in assets} == {"SIMULATED"}
    assert db_client.get("/api/v1/assets?provenance=LIVE", headers=eng).json()["total"] == 0


def test_only_tools_with_assets_sync(db_client: TestClient, eng: dict[str, str]) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "openvas", "name": "Scanner", "mode": "SIMULATED"},
    ).json()
    refused = db_client.post(f"/api/v1/integrations/{created['id']}/sync", headers=eng)
    assert refused.json()["error"]["code"] == "sync_not_supported"


def test_who_can_see_and_sync_assets(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    auditor = _headers(db_app, "audrey@example.com", Role.AUDITOR)
    analyst = _headers(db_app, "ana@example.com", Role.SECURITY_ANALYST)
    assert db_client.get("/api/v1/assets", headers=analyst).status_code == 200
    assert db_client.get("/api/v1/assets", headers=auditor).status_code == 200
    for headers in (auditor, analyst):
        refused = db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=headers)
        assert refused.status_code == 403


def test_another_tenant_sees_none_of_the_assets(
    db_app: FastAPI,
    db_client: TestClient,
    migrator_engine: Engine,
    eng: dict[str, str],
    wazuh: FakeWazuh,
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=eng)
    other = create_tenant(migrator_engine, "other-co")
    outsider = _headers(db_app, "olga@other.example", Role.SECURITY_ENGINEER, other)
    assert db_client.get("/api/v1/assets", headers=outsider).json()["total"] == 0
    lab_asset = db_client.get("/api/v1/assets", headers=eng).json()["items"][0]["id"]
    assert db_client.get(f"/api/v1/assets/{lab_asset}", headers=outsider).status_code == 404
    refused = db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=outsider)
    assert refused.status_code == 404


def test_the_app_role_cannot_relabel_or_delete_an_asset(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=eng)
    engine = build_engine(make_settings(), DbRole.APP)
    try:
        for statement in (
            "UPDATE palisade.assets SET provenance = 'DEMO', source_integration_id = NULL",
            "UPDATE palisade.assets SET source_ref = 'forged'",
            "DELETE FROM palisade.assets",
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


def test_a_pin_can_be_removed_and_that_is_audited(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration_id = _pinned(db_client, eng, wazuh)
    base = f"/api/v1/integrations/{integration_id}"
    unpinned = db_client.delete(f"{base}/tls/pin", headers=eng).json()
    assert (unpinned["tls_pin"], unpinned["tls_trusted"]) == (None, False)
    assert db_client.delete(f"{base}/tls/pin", headers=eng).status_code == 200  # idempotent
    (entry,) = audit_entries(db_app, AuditAction.INTEGRATION_TLS_UNPINNED)
    assert entry.details is not None
    assert entry.details["sha256"].replace(":", "").lower() == wazuh.sha256


def test_certificates_are_only_read_from_live_https_servers(
    db_client: TestClient, eng: dict[str, str]
) -> None:
    plain = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh", "name": "plain", "base_url": "http://127.0.0.1:9"},
    ).json()
    refused = db_client.post(f"/api/v1/integrations/{plain['id']}/tls/inspect", headers=eng)
    assert refused.json()["error"]["code"] == "not_https"
    demo = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh", "name": "demo", "mode": "SIMULATED"},
    ).json()
    refused = db_client.post(f"/api/v1/integrations/{demo['id']}/tls/inspect", headers=eng)
    assert refused.json()["error"]["code"] == "not_https"

    closed = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh", "name": "closed", "base_url": "https://127.0.0.1:9"},
    ).json()
    down = db_client.post(f"/api/v1/integrations/{closed['id']}/tls/inspect", headers=eng)
    assert (down.status_code, down.json()["error"]["code"]) == (502, "tool_unreachable")
    assert "refused or unreachable" in down.json()["error"]["message"]


def test_a_login_is_never_sent_over_plain_http(db_client: TestClient, eng: dict[str, str]) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={
            "connector": "wazuh",
            "name": "plain",
            "base_url": "http://127.0.0.1:9",
            "credential": "palisade:x",
        },
    ).json()
    refused = db_client.post(f"/api/v1/integrations/{created['id']}/sync", headers=eng)
    assert "a login is only sent over https" in refused.json()["error"]["message"]


def test_a_self_signed_server_checked_against_public_cas_says_to_pin_it(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration = _create(db_client, eng, wazuh, verify_tls=True)
    health = db_client.post(f"/api/v1/integrations/{integration['id']}/health-check", headers=eng)
    assert health.json()["outcome"] == "DOWN"
    assert health.json()["detail"] == (
        "TLS verification failed: if the server uses its own certificate, read it and pin it"
    )
    assert wazuh.requests == []  # the handshake failed: no login was sent


def test_signed_in_calls_wait_longer_than_a_reachability_probe(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    # Seen on a lab laptop: Wazuh's sign-in took longer than the 5-second probe timeout.
    db_app.state.settings = db_app.state.settings.model_copy(
        update={"integration_probe_timeout_seconds": 1.0, "integration_api_timeout_seconds": 5.0}
    )
    integration_id = _pinned(db_client, eng, wazuh)
    wazuh.sign_in_delay = 1.5
    health = db_client.post(f"/api/v1/integrations/{integration_id}/health-check", headers=eng)
    assert health.json()["outcome"] == "HEALTHY", health.json()
    sync = db_client.post(f"/api/v1/integrations/{integration_id}/sync", headers=eng)
    assert sync.status_code == 200
