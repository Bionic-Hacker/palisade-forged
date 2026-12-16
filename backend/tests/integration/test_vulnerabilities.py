"""Vulnerabilities from the Wazuh indexer (ADR-0012).

Against a stand-in Wazuh over real TLS. The rules under test: a finding opens, resolves only
when a complete read no longer contains it, reopens when it returns, and every change is in an
append-only history; an incomplete read never resolves anything.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.services.audit import AuditAction
from tests.fake_wazuh import FakeWazuh, agent, running_fake_wazuh, vuln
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
        server.agents = [agent("000", "wazuh.manager"), agent("001", "dc01.corp.example")]
        server.vulnerabilities = [
            vuln("001", "CVE-2023-0286", "openssl", "3.0.7", severity="High", score=7.4),
            vuln("001", "CVE-2023-0286", "openssl", "3.0.7", arch="i686", score=7.4),
            vuln(
                "001",
                "CVE-2024-6387",
                "openssh-server",
                "8.7p1",
                severity="Critical",
                score=9.8,
                condition="Package less than 9.8p1",
            ),
            vuln(
                "000",
                "CVE-2023-0286",
                "openssl",
                "3.0.6",
                score=7.4,
                agent_name="wazuh.manager",
            ),
        ]
        server.vuln_page_size = 2
        yield server


def _register(client: TestClient, headers: dict[str, str], server: FakeWazuh, connector: str):  # type: ignore[no-untyped-def]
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


def _sync(client: TestClient, headers: dict[str, str], integration: str):  # type: ignore[no-untyped-def]
    response = client.post(f"/api/v1/integrations/{integration}/sync", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _vulns(client: TestClient, headers: dict[str, str], query: str = ""):  # type: ignore[no-untyped-def]
    response = client.get(f"/api/v1/vulnerabilities?{query}", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def test_a_sync_opens_live_findings_linked_to_their_assets(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    server_api = _register(db_client, eng, wazuh, "wazuh")
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    _sync(db_client, eng, server_api)

    out = _sync(db_client, eng, indexer)
    v = out["vulnerabilities"]
    assert (v["total"], v["opened"], v["resolved"], v["open_now"], v["complete"]) == (
        4,
        4,
        0,
        4,
        True,
    )
    assert out["detail"].endswith("4 vulnerabilities: 4 new, 0 reopened, 0 resolved, 4 open")

    page = _vulns(db_client, eng)
    assert page["total"] == 4
    assert page["open"]["critical"] == 1
    assert page["open"]["high"] == 3
    # Worst first: severity, then score.
    assert page["items"][0]["cve"] == "CVE-2024-6387"
    first = page["items"][0]
    assert first["fixed_version"] == "9.8p1"
    assert first["condition"] == "Package less than 9.8p1"
    assert first["provenance"] == "LIVE"
    assert first["integration_id"] == indexer
    assert first["status"] == "open"
    dc01 = db_client.get("/api/v1/assets?q=dc01", headers=eng).json()["items"][0]
    assert first["asset_id"] == dc01["id"]
    # The same CVE on two architectures of one package: two findings.
    archs = {i["package_arch"] for i in page["items"] if i["host_name"] == "dc01.corp.example"}
    assert archs == {"x86_64", "i686"}
    # Each asset shows its open findings by severity.
    assert dc01["open_vulnerabilities"] == {
        "critical": 1,
        "high": 2,
        "medium": 0,
        "low": 0,
        "unscored": 0,
        "total": 3,
    }

    detail = db_client.get(f"/api/v1/vulnerabilities/{first['id']}", headers=eng).json()
    assert [e["kind"] for e in detail["events"]] == ["opened"]
    (entry,) = [
        e
        for e in audit_entries(db_app, AuditAction.INTEGRATION_SYNCED)
        if e.details and e.details.get("kind") == "vulnerabilities"
    ]
    assert entry.details is not None
    assert entry.details["opened_by_severity"] == {"critical": 1, "high": 3}


def test_a_finding_resolves_when_a_complete_read_no_longer_has_it_and_reopens(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    _sync(db_client, eng, indexer)
    patched = wazuh.vulnerabilities.pop(2)  # type: ignore[union-attr]  # openssh upgraded

    v = _sync(db_client, eng, indexer)["vulnerabilities"]
    assert (v["resolved"], v["open_now"]) == (1, 3)
    resolved = _vulns(db_client, eng, "status=resolved")["items"]
    assert [r["cve"] for r in resolved] == ["CVE-2024-6387"]
    assert resolved[0]["resolved_at"] is not None

    wazuh.vulnerabilities.append(patched)  # type: ignore[union-attr]  # rolled back
    v = _sync(db_client, eng, indexer)["vulnerabilities"]
    assert (v["reopened"], v["open_now"]) == (1, 4)
    detail = db_client.get(f"/api/v1/vulnerabilities/{resolved[0]['id']}", headers=eng).json()
    assert [e["kind"] for e in detail["events"]] == ["opened", "resolved", "reopened"]
    assert detail["status"] == "open"
    assert detail["resolved_at"] is None
    reopened = _vulns(db_client, eng, "status=reopened")["items"]
    assert [r["cve"] for r in reopened] == ["CVE-2024-6387"]

    again = _sync(db_client, eng, indexer)["vulnerabilities"]
    assert (again["opened"], again["reopened"], again["resolved"]) == (0, 0, 0)


def test_an_incomplete_read_resolves_nothing(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    wazuh.alerts = []
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    _sync(db_client, eng, indexer)
    # The second page fails: half the findings were read, the rest look "missing".
    wazuh.vuln_fail_on_page = 1
    out = _sync(db_client, eng, indexer)  # alerts still sync
    v = out["vulnerabilities"]
    assert (v["complete"], v["resolved"], v["open_now"]) == (False, 0, 4)
    assert "incomplete read, nothing resolved" in v["detail"]
    assert "answered 500" in v["detail"]
    # A failed shard, likewise.
    wazuh.vuln_fail_on_page = None
    wazuh.vuln_shard_failure = True
    v = _sync(db_client, eng, indexer)["vulnerabilities"]
    assert (v["complete"], v["resolved"], v["open_now"]) == (False, 0, 4)
    # And an index that disappeared.
    wazuh.vuln_shard_failure = False
    wazuh.vulnerabilities = None
    v = _sync(db_client, eng, indexer)["vulnerabilities"]
    assert (v["complete"], v["resolved"], v["open_now"]) == (False, 0, 4)
    assert "has not written vulnerability data yet" in v["detail"]
    assert _vulns(db_client, eng, "status=resolved")["total"] == 0


def test_findings_group_by_package_and_condition(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    _sync(db_client, eng, indexer)
    groups = db_client.get("/api/v1/vulnerabilities/by-package", headers=eng).json()
    assert groups["total"] == 2
    # Nothing is known about these CVEs or hosts, so every finding has the same, strictest
    # deadline (ADR-0013); the wider remediation comes first.
    second, first = groups["items"]
    assert (first["package_name"], first["worst_severity"], first["host_count"]) == (
        "openssh-server",
        "critical",
        1,
    )
    assert all(g["most_urgent_tier"] == "3d" and g["earliest_due_at"] for g in groups["items"])
    assert second["package_name"] == "openssl"
    assert second["finding_count"] == 3
    assert second["host_count"] == 2
    assert second["cves"] == ["CVE-2023-0286"]
    assert second["versions"] == ["3.0.6", "3.0.7"]
    assert second["fixed_version"] == "3.0.8-1.amzn2023"

    # Paging walks the same order: each page holds the next group, and the total stays whole.
    pages = [
        db_client.get(f"/api/v1/vulnerabilities/by-package?limit=1&offset={o}", headers=eng).json()
        for o in (0, 1, 2)
    ]
    assert [p["total"] for p in pages] == [2, 2, 2]
    assert [g["package_name"] for p in pages for g in p["items"]] == [
        g["package_name"] for g in groups["items"]
    ]
    assert pages[2]["items"] == []
    too_far = db_client.get("/api/v1/vulnerabilities/by-package?offset=100001", headers=eng)
    assert too_far.status_code == 422


def test_findings_can_be_filtered(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    _sync(db_client, eng, indexer)
    cves = lambda q: sorted(i["cve"] for i in _vulns(db_client, eng, q)["items"])  # noqa: E731
    assert cves("severity=critical") == ["CVE-2024-6387"]
    assert cves("q=openssh") == ["CVE-2024-6387"]
    assert cves("q=wazuh.manager") == ["CVE-2023-0286"]
    assert cves("cve=cve-2024-6387") == ["CVE-2024-6387"]
    assert len(cves("package=openssl")) == 3
    assert len(cves("opened_within_hours=24")) == 4
    assert cves("status=resolved") == []
    assert _vulns(db_client, eng, "provenance=SIMULATED")["total"] == 0
    bad = db_client.get("/api/v1/vulnerabilities?status=fixed", headers=eng)
    assert bad.status_code == 422
    missing = db_client.get(f"/api/v1/vulnerabilities/{uuid.uuid4()}", headers=eng)
    assert missing.status_code == 404


def test_a_simulated_indexer_produces_simulated_findings(
    db_client: TestClient, eng: dict[str, str]
) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh_indexer", "name": "Demo indexer", "mode": "SIMULATED"},
    ).json()
    v = _sync(db_client, eng, created["id"])["vulnerabilities"]
    assert v["opened"] == v["total"] > 0
    assert v["complete"] is True
    page = _vulns(db_client, eng)
    assert {i["provenance"] for i in page["items"]} == {"SIMULATED"}
    assert all(i["integration_id"] == created["id"] for i in page["items"])
    again = _sync(db_client, eng, created["id"])["vulnerabilities"]
    assert (again["opened"], again["resolved"]) == (0, 0)


def test_who_can_read_vulnerabilities(db_app: FastAPI, db_client: TestClient) -> None:
    for role in (Role.SECURITY_ANALYST, Role.VULNERABILITY_MANAGER, Role.AUDITOR):
        headers = _headers(db_app, f"{role.value.lower()}@example.com", role)
        assert db_client.get("/api/v1/vulnerabilities", headers=headers).status_code == 200
    executive = _headers(db_app, "exec@example.com", Role.EXECUTIVE)
    assert db_client.get("/api/v1/vulnerabilities", headers=executive).status_code == 403


def test_another_tenant_sees_none_of_them(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    wazuh: FakeWazuh,
    migrator_engine: Engine,
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    _sync(db_client, eng, indexer)
    mine = _vulns(db_client, eng)["items"][0]
    other = create_tenant(migrator_engine, "other-co")
    theirs = _headers(db_app, "oscar@other.example", Role.SECURITY_ENGINEER, other)
    assert _vulns(db_client, theirs)["total"] == 0
    assert db_client.get("/api/v1/vulnerabilities/by-package", headers=theirs).json()["total"] == 0
    found = db_client.get(f"/api/v1/vulnerabilities/{mine['id']}", headers=theirs)
    assert found.status_code == 404


def test_the_app_role_cannot_rewrite_a_finding_or_its_history(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh, db_app: FastAPI
) -> None:
    indexer = _register(db_client, eng, wazuh, "wazuh_indexer")
    _sync(db_client, eng, indexer)
    from app.core.config import DbRole
    from app.db.session import build_engine
    from tests.conftest import make_settings

    engine = build_engine(make_settings(), DbRole.APP)
    statements = [
        "UPDATE palisade.finding_vulnerability SET cve = 'CVE-0000-0000'",
        "UPDATE palisade.finding_vulnerability SET package_name = 'nothing'",
        "UPDATE palisade.findings SET provenance = 'SIMULATED'",
        "UPDATE palisade.findings SET kind = 'package_vulnerability'",
        "UPDATE palisade.findings SET source_ref = 'forged'",
        "DELETE FROM palisade.findings",
        "DELETE FROM palisade.finding_vulnerability",
        "UPDATE palisade.finding_events SET kind = 'resolved'",
        "DELETE FROM palisade.finding_events",
    ]
    try:
        for statement in statements:
            with engine.begin() as conn:
                conn.execute(
                    text("SELECT set_config('palisade.tenant_id', :t, true)"),
                    {"t": str(LAB_TENANT_ID)},
                )
                with pytest.raises(DBAPIError, match="permission denied"):
                    conn.execute(text(statement))
    finally:
        engine.dispose()


FIXTURE = "palisade-fixture-vulnerabilities-test"


def _create(client: TestClient, headers: dict[str, str], server: FakeWazuh, **extra: object):  # type: ignore[no-untyped-def]
    return client.post(
        "/api/v1/integrations",
        headers=headers,
        json={
            "connector": "wazuh_indexer",
            "name": f"fixture {uuid.uuid4().hex[:6]}",
            "mode": "LIVE",
            "base_url": server.url,
            "credential": server.login,
            **extra,
        },
    )


def test_an_indexer_reads_wazuhs_own_vulnerability_indices_by_default(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    created = _create(db_client, eng, wazuh)
    assert created.json()["vulnerability_index"] == "wazuh-states-vulnerabilities-*"
    # Naming the default stores nothing: it is the same integration.
    named = _create(db_client, eng, wazuh, vulnerability_index="wazuh-states-vulnerabilities-*")
    assert named.json()["vulnerability_index"] == "wazuh-states-vulnerabilities-*"
    server_api = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "wazuh", "name": "manager", "mode": "LIVE", "base_url": wazuh.url},
    )
    assert server_api.json()["vulnerability_index"] is None


def test_an_indexer_registered_with_a_fixture_index_reads_only_that_index(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh, db_app: FastAPI
) -> None:
    wazuh.vulnerability_indices[FIXTURE] = [
        vuln("990", "CVE-2099-00001", "palisade-smoke-fixture", "1.0.0", agent_name="smoke-fixture")
    ]
    created = _create(db_client, eng, wazuh, vulnerability_index=FIXTURE)
    assert created.status_code == 201, created.text
    assert created.json()["vulnerability_index"] == FIXTURE
    entry = audit_entries(db_app, AuditAction.INTEGRATION_CREATED)[-1]
    assert entry.details["vulnerability_index"] == FIXTURE
    integration = created.json()["id"]
    seen = db_client.post(f"/api/v1/integrations/{integration}/tls/inspect", headers=eng)
    db_client.put(
        f"/api/v1/integrations/{integration}/tls/pin",
        headers=eng,
        json={"sha256": seen.json()["sha256"]},
    )

    v = _sync(db_client, eng, integration)["vulnerabilities"]
    assert (v["complete"], v["opened"], v["open_now"]) == (True, 1, 1)
    found = _vulns(db_client, eng)["items"]
    assert [(f["cve"], f["host_name"]) for f in found] == [("CVE-2099-00001", "smoke-fixture")]
    searched = {r["path"] for r in wazuh.requests if r["path"].endswith("/_search")}
    assert f"/{FIXTURE}/_search" in searched
    assert "/wazuh-states-vulnerabilities-*/_search" not in searched

    # The fixture index is dropped: a missing index resolves nothing.
    del wazuh.vulnerability_indices[FIXTURE]
    v = _sync(db_client, eng, integration)["vulnerabilities"]
    assert (v["complete"], v["resolved"], v["open_now"]) == (False, 0, 1)
    assert f"no index matches {FIXTURE}" in v["detail"]


@pytest.mark.parametrize(
    ("connector", "index", "code"),
    [
        ("wazuh", FIXTURE, "no_vulnerabilities"),
        ("wazuh_indexer", "wazuh-alerts-*", "vulnerability_index_refused"),
        ("wazuh_indexer", "palisade-fixture-a,wazuh-alerts-*", "vulnerability_index_refused"),
        ("wazuh_indexer", "palisade-fixture-a/_doc/1", "vulnerability_index_refused"),
        ("wazuh_indexer", "_all", "vulnerability_index_refused"),
    ],
)
def test_a_vulnerability_index_outside_the_rules_is_refused(
    db_client: TestClient,
    eng: dict[str, str],
    wazuh: FakeWazuh,
    connector: str,
    index: str,
    code: str,
) -> None:
    refused = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={
            "connector": connector,
            "name": "refused",
            "mode": "LIVE",
            "base_url": wazuh.url,
            "vulnerability_index": index,
        },
    )
    assert refused.status_code == 422, refused.text
    assert refused.json()["error"]["code"] == code


def test_the_vulnerability_index_cannot_be_changed_after_registration(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration = _create(db_client, eng, wazuh).json()["id"]
    changed = db_client.patch(
        f"/api/v1/integrations/{integration}",
        headers=eng,
        json={"vulnerability_index": FIXTURE},
    )
    assert changed.status_code == 422
    after = db_client.get(f"/api/v1/integrations/{integration}", headers=eng).json()
    assert after["vulnerability_index"] == "wazuh-states-vulnerabilities-*"


def test_the_database_refuses_an_index_outside_the_rules(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    integration = _create(db_client, eng, wazuh).json()["id"]
    from app.core.config import DbRole
    from app.db.session import build_engine
    from tests.conftest import make_settings

    engine = build_engine(make_settings(), DbRole.APP)
    try:
        for bad in ("wazuh-alerts-*", "palisade-fixture-a,b", "_all", "palisade-fixture-*x"):
            with engine.begin() as conn:
                conn.execute(
                    text("SELECT set_config('palisade.tenant_id', :t, true)"),
                    {"t": str(LAB_TENANT_ID)},
                )
                with pytest.raises(DBAPIError, match="vulnerability_index_allowed"):
                    conn.execute(
                        text(
                            "UPDATE palisade.integrations SET vulnerability_index = :v "
                            "WHERE id = :i"
                        ),
                        {"v": bad, "i": integration},
                    )
        with engine.begin() as conn:  # and accepts one inside them
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, true)"),
                {"t": str(LAB_TENANT_ID)},
            )
            conn.execute(
                text("UPDATE palisade.integrations SET vulnerability_index = :v WHERE id = :i"),
                {"v": "palisade-fixture-run_7*", "i": integration},
            )
    finally:
        engine.dispose()
