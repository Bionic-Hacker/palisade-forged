"""The Greenbone connector end to end (ADR-0017): pin, sign in as an Observer over GMP, sync
finished scan reports into network findings with deadlines.

Against tests/fake_gmp.py, a stand-in gvmd over real TLS with a self-signed certificate.
"""

from __future__ import annotations

import csv
import io
import uuid
from collections.abc import Iterator
from datetime import date, timedelta
from typing import Any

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
from tests.fake_gmp import FakeGmp, result, running_fake_gmp
from tests.helpers import audit_entries, bearer, create_tenant, create_user, session_token

pytestmark = [pytest.mark.security, pytest.mark.db]

LOG4SHELL = "CVE-2021-44228"
SSH_PREFIX_CVE = "CVE-2023-48795"
HTTP2_DOS_CVE = "CVE-2023-44487"
WEB01 = "10.20.1.15"  # the simulated Wazuh's web01.corp.example
DC01 = "10.20.0.10"  # and dc01.corp.example


def _headers(app: FastAPI, email: str, role: Role) -> dict[str, str]:
    user = create_user(app, email, role=role, mfa_enabled=True, mfa_secret=b"x")
    return bearer(session_token(app, user))


@pytest.fixture
def eng(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "erin@example.com", Role.SECURITY_ENGINEER)


@pytest.fixture
def manager(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "maya@example.com", Role.VULNERABILITY_MANAGER)


@pytest.fixture
def gvmd() -> Iterator[FakeGmp]:
    with running_fake_gmp() as server:
        yield server


def _register(client: TestClient, headers: dict[str, str], server: FakeGmp, **extra: Any) -> str:
    body = {
        "connector": "openvas",
        "name": "Greenbone lab",
        "mode": "LIVE",
        "base_url": server.url,
        "verify_tls": False,
        "credential": server.login(),
        **extra,
    }
    response = client.post("/api/v1/integrations", headers=headers, json=body)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _pin(client: TestClient, headers: dict[str, str], integration: str) -> None:
    seen = client.post(f"/api/v1/integrations/{integration}/tls/inspect", headers=headers)
    assert seen.status_code == 200, seen.text
    pinned = client.put(
        f"/api/v1/integrations/{integration}/tls/pin",
        headers=headers,
        json={"sha256": seen.json()["sha256"]},
    )
    assert pinned.status_code == 200, pinned.text


def _sync(client: TestClient, headers: dict[str, str], integration: str) -> dict[str, Any]:
    response = client.post(f"/api/v1/integrations/{integration}/sync", headers=headers)
    assert response.status_code == 200, response.text
    return dict(response.json())


def _network(client: TestClient, headers: dict[str, str], query: str = "") -> dict[str, Any]:
    page = client.get(
        f"/api/v1/vulnerabilities?kind=network_vulnerability{query}", headers=headers
    ).json()
    return {v["cve"]: v for v in page["items"]}


def _weaknesses(client: TestClient, headers: dict[str, str], query: str = "") -> dict[str, Any]:
    """Results without a CVE (ADR-0020), by test name."""
    page = client.get(
        f"/api/v1/vulnerabilities?kind=network_weakness{query}", headers=headers
    ).json()
    return {v["title"]: v for v in page["items"]}


def _wazuh_assets(client: TestClient, headers: dict[str, str]) -> dict[str, str]:
    """The simulated Wazuh's hosts, as Assets: what a scan's addresses are matched against."""
    created = client.post(
        "/api/v1/integrations",
        headers=headers,
        json={"connector": "wazuh", "name": "Wazuh (simulated)", "mode": "SIMULATED"},
    ).json()
    _sync(client, headers, created["id"])
    items = client.get("/api/v1/assets", headers=headers).json()["items"]
    return {a["ip_address"]: a["id"] for a in items if a["ip_address"]}


def _scan(gvmd: FakeGmp) -> Any:
    return gvmd.add_task(
        "lab hosts",
        [WEB01, DC01],
        [
            result(WEB01, [SSH_PREFIX_CVE], port="22/tcp", severity=5.9, hostname="web01"),
            result(WEB01, [HTTP2_DOS_CVE], port="443/tcp", severity=7.5, hostname="web01"),
            result(DC01, [LOG4SHELL], port="8443/tcp", severity=10.0),
            result(DC01, [], port="3389/tcp", severity=4.3, name="Weak RDP encryption"),
        ],
    )


# --- trusting the scanner --------------------------------------------------------------------


def test_until_pinned_only_a_login_free_check_reaches_the_scanner(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _register(db_client, eng, gvmd)
    health = db_client.post(f"/api/v1/integrations/{integration}/health-check", headers=eng).json()
    assert health["outcome"] == "HEALTHY"
    assert health["detail"].startswith("Greenbone answers GMP 22.7 (reachable only:")
    assert gvmd.commands == ["get_version"]
    assert not gvmd.sent_password()

    refused = db_client.post(f"/api/v1/integrations/{integration}/sync", headers=eng)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "cannot_sign_in"
    assert not gvmd.sent_password()


def test_once_pinned_the_observer_signs_in(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    health = db_client.post(f"/api/v1/integrations/{integration}/health-check", headers=eng).json()
    assert health["outcome"] == "HEALTHY", health
    assert health["detail"] == (
        "signed in as palisade: GMP 22.7, 1 scan tasks visible, 1 with a finished report"
    )


def test_a_wrong_login_is_a_degraded_scanner_not_a_down_one(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _register(db_client, eng, gvmd, credential="palisade:wrong-password")
    _pin(db_client, eng, integration)
    health = db_client.post(f"/api/v1/integrations/{integration}/health-check", headers=eng).json()
    assert (health["outcome"], health["detail"]) == ("DEGRADED", "Greenbone refused the login")


def test_a_changed_certificate_is_refused_before_the_login(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    with running_fake_gmp() as impostor:  # same name, different certificate
        engine = build_engine(make_settings(), DbRole.MIGRATOR)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE palisade.integrations SET base_url = :u WHERE id = :i"),
                    {"u": impostor.url, "i": integration},
                )
        finally:
            engine.dispose()
        failed = db_client.post(f"/api/v1/integrations/{integration}/sync", headers=eng)
        assert failed.status_code == 502
        assert "does not match the pinned one" in failed.json()["error"]["message"]
        assert impostor.received == []


# --- findings ---------------------------------------------------------------------------------


def test_a_sync_opens_network_findings_with_deadlines_on_their_assets(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    assets = _wazuh_assets(db_client, eng)
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    out = _sync(db_client, eng, integration)
    assert out["kind"] == "scan"
    assert out["provenance"] == "LIVE"
    assert out["vulnerabilities"]["opened"] == 4  # three CVEs, and one result without one
    assert out["vulnerabilities"]["complete"] is True
    assert "4 results (QoD 70%+), 1 without a CVE;" in out["detail"]

    found = _network(db_client, eng)
    assert sorted(found) == sorted([SSH_PREFIX_CVE, HTTP2_DOS_CVE, LOG4SHELL])
    rapid = found[HTTP2_DOS_CVE]
    assert (rapid["kind"], rapid["provenance"], rapid["package_name"]) == (
        "network_vulnerability",
        "LIVE",
        None,
    )
    assert (rapid["severity"], rapid["score"], rapid["host_name"]) == ("high", 7.5, "web01")
    assert rapid["network"]["host_ip"] == WEB01
    assert (rapid["network"]["port"], rapid["network"]["protocol"]) == (443, "tcp")
    assert rapid["network"]["qod"] == 80
    assert rapid["network"]["solution_type"] == "VendorFix"
    # The scanner's address finds the asset Wazuh knows, and so its exposure (ADR-0013).
    assert rapid["asset_id"] == assets[WEB01]
    assert found[LOG4SHELL]["asset_id"] == assets[DC01]
    # Every network finding has a deadline as soon as it opens, like any vulnerability.
    for v in found.values():
        assert v["remediation_tier"] is not None
        assert v["due_at"] is not None
        assert "publicly exposed (assumed: exposure not set)" in v["remediation_basis"]
        assert v["remediation_policy"] == "bod-26-04"

    (synced,) = [
        e
        for e in audit_entries(db_app, AuditAction.INTEGRATION_SYNCED)
        if (e.details or {}).get("kind") == "scan"
    ]
    assert synced.details is not None
    assert synced.details["opened"] == 4
    assert synced.details["without_cve"] == 1
    assert synced.details["hosts_scanned"] == 2


def test_a_finding_resolves_only_when_its_host_was_scanned_again(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    task = _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)

    # Next scan covers web01 only, and Rapid Reset is fixed there. dc01 was not scanned.
    gvmd.rescan(
        task,
        [WEB01],
        [result(WEB01, [SSH_PREFIX_CVE], port="22/tcp", severity=5.9, hostname="web01")],
    )
    out = _sync(db_client, eng, integration)
    assert out["vulnerabilities"]["resolved"] == 1
    everything = _network(db_client, eng, "&status=all")
    assert everything[HTTP2_DOS_CVE]["status"] == "resolved"
    assert everything[SSH_PREFIX_CVE]["status"] == "open"
    # Not scanned is not fixed: Log4Shell on dc01 stays open.
    assert everything[LOG4SHELL]["status"] == "open"

    # It comes back: reopened, with its history.
    gvmd.rescan(task, [WEB01], [result(WEB01, [HTTP2_DOS_CVE], port="443/tcp", hostname="web01")])
    out = _sync(db_client, eng, integration)
    assert out["vulnerabilities"]["reopened"] == 1
    finding = _network(db_client, eng)[HTTP2_DOS_CVE]
    detail = db_client.get(f"/api/v1/vulnerabilities/{finding['id']}", headers=eng).json()
    assert [e["kind"] for e in detail["events"]] == ["opened", "resolved", "reopened"]


def test_an_unfinished_scan_resolves_nothing(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    task = _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)
    assert task.report is not None
    gvmd.rescan(task, [WEB01, DC01], [])
    task.report.status = "Interrupted"
    out = _sync(db_client, eng, integration)
    assert out["vulnerabilities"]["complete"] is False
    assert out["vulnerabilities"]["resolved"] == 0
    assert "its last report is interrupted" in out["detail"]
    assert len(_network(db_client, eng)) == 3


def test_network_findings_group_into_remediations_by_test(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    oid = "1.3.6.1.4.1.25623.1.0.104999"
    gvmd.add_task(
        "two hosts, one problem",
        [WEB01, DC01],
        [
            result(
                WEB01, [SSH_PREFIX_CVE], port="22/tcp", oid=oid, name="SSH Terrapin", severity=5.9
            ),
            result(
                DC01, [SSH_PREFIX_CVE], port="22/tcp", oid=oid, name="SSH Terrapin", severity=5.9
            ),
        ],
    )
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)
    groups = db_client.get(
        "/api/v1/vulnerabilities/by-package?kind=network_vulnerability", headers=eng
    ).json()["items"]
    (group,) = groups
    assert (group["kind"], group["package_name"], group["nvt_oid"]) == (
        "network_vulnerability",
        "SSH Terrapin",
        oid,
    )
    assert (group["host_count"], group["finding_count"], group["versions"]) == (2, 2, ["22/tcp"])
    assert group["condition"].startswith("Update the affected software")
    # The group's findings, by test.
    by_test = _network(db_client, eng, f"&nvt={oid}")
    assert (
        len(db_client.get(f"/api/v1/vulnerabilities?nvt={oid}", headers=eng).json()["items"]) == 2
    )
    assert list(by_test) == [SSH_PREFIX_CVE]


def test_accepting_a_network_findings_risk_works_like_any_other(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str], gvmd: FakeGmp
) -> None:
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)
    finding = _network(db_client, eng)[SSH_PREFIX_CVE]["id"]
    asked = db_client.post(
        f"/api/v1/vulnerabilities/{finding}/exceptions",
        headers=eng,
        json={"reason": "A jump host only, behind the VPN; patch window in January.", "days": 30},
    )
    assert asked.status_code == 202, asked.text
    approved = db_client.post(
        f"/api/v1/approvals/{asked.json()['id']}/approve", headers=manager, json={}
    )
    assert approved.status_code == 200, approved.text
    (listed,) = db_client.get("/api/v1/exceptions", headers=eng).json()["items"]
    assert (listed["cve"], listed["package_name"], listed["port"]) == (
        SSH_PREFIX_CVE,
        None,
        "22/tcp",
    )
    assert (
        _network(db_client, eng)[SSH_PREFIX_CVE]["exception"]["approved_by"] == "maya@example.com"
    )


def test_the_report_counts_network_findings_and_says_where_they_were_found(
    db_client: TestClient, manager: dict[str, str], eng: dict[str, str], gvmd: FakeGmp
) -> None:
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)
    start, end = date.today() - timedelta(days=1), date.today() + timedelta(days=92)
    exported = db_client.get(
        f"/api/v1/reports/vulnerabilities/export?from={start}&to={end}", headers=manager
    )
    assert exported.status_code == 200, exported.text
    rows = list(csv.DictReader(io.StringIO(exported.text)))
    by_cve = {r["cve"]: r for r in rows}
    assert by_cve[HTTP2_DOS_CVE]["port"] == "443/tcp"
    assert by_cve[HTTP2_DOS_CVE]["package"] == ""
    assert by_cve[HTTP2_DOS_CVE]["host"] == "web01"
    assert by_cve[HTTP2_DOS_CVE]["deadline_policy"] == "bod-26-04"
    # A result without a CVE is in the evidence too, named by its test (ADR-0020).
    weak = by_cve[""]
    assert (weak["finding"], weak["port"], weak["tier"]) == (
        "Weak RDP encryption",
        "3389/tcp",
        "90d",
    )
    assert weak["deadline_policy"] == "adr-0020"


def test_a_simulated_greenbone_produces_simulated_network_findings(
    db_client: TestClient, eng: dict[str, str]
) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "openvas", "name": "Greenbone (simulated)", "mode": "SIMULATED"},
    ).json()
    out = _sync(db_client, eng, created["id"])
    assert (out["kind"], out["provenance"]) == ("scan", "SIMULATED")
    found = _network(db_client, eng)
    assert {v["provenance"] for v in found.values()} == {"SIMULATED"}
    assert "CVE-2020-1472" in found


# --- the database holds the line ----------------------------------------------------------


def test_the_database_keeps_details_matched_to_their_kind(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)
    network = _network(db_client, eng)[SSH_PREFIX_CVE]["id"]
    engine = build_engine(make_settings(), DbRole.APP)

    def attempt(sql: str, **params: object) -> None:
        with engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, true)"),
                {"t": str(LAB_TENANT_ID)},
            )
            conn.execute(text(sql), params)

    try:
        # The host, port and test are fixed at insert; so are the CVE and the (absent) package.
        for statement in (
            "UPDATE palisade.finding_network SET host_ip = '10.9.9.9'",
            "UPDATE palisade.finding_network SET port = 1",
            "UPDATE palisade.finding_network SET nvt_oid = '1.2.3.4'",
            "UPDATE palisade.finding_vulnerability SET package_name = 'openssh'",
            "DELETE FROM palisade.finding_network",
        ):
            with pytest.raises(DBAPIError, match="permission denied"):
                attempt(statement)
        # A package finding cannot be given network details, nor a network one a package.
        package_id = uuid.uuid4()
        with pytest.raises(DBAPIError, match="network details belong to a network finding"):
            attempt(
                "WITH f AS (INSERT INTO palisade.findings (id, tenant_id, integration_id, kind, "
                "title, status, first_seen_at, opened_at, last_seen_at, last_sync_run, "
                "provenance, source_ref, observed_at, source_integration_id, forensic_triage) "
                "VALUES (:id, :t, :i, 'package_vulnerability', 'x', 'open', now(), now(), now(), "
                ":id, 'LIVE', 'forged', now(), :i, false) RETURNING id) "
                "INSERT INTO palisade.finding_network (finding_id, tenant_id, host_ip, "
                "port_label, nvt_oid, nvt_name) SELECT id, :t, '10.0.0.1', 'general/tcp', "
                "'1.2.3.4', 'x' FROM f",
                id=package_id,
                t=LAB_TENANT_ID,
                i=uuid.UUID(integration),
            )
        with pytest.raises(DBAPIError, match="a network vulnerability has no package"):
            attempt(
                "INSERT INTO palisade.finding_vulnerability (finding_id, tenant_id, cve, "
                "package_name, under_evaluation) VALUES (:f, :t, 'CVE-2024-0001', 'x', false)",
                f=uuid.UUID(network),
                t=LAB_TENANT_ID,
            )
        # A result without a CVE cannot be given one afterwards (ADR-0020).
        weak = _weaknesses(db_client, eng)["Weak RDP encryption"]["id"]
        with pytest.raises(DBAPIError, match="a result without a CVE has no vulnerability"):
            attempt(
                "INSERT INTO palisade.finding_vulnerability (finding_id, tenant_id, cve, "
                "under_evaluation) VALUES (:f, :t, 'CVE-2024-0001', false)",
                f=uuid.UUID(weak),
                t=LAB_TENANT_ID,
            )
        # A deadline always names the policy that gave it, and only that policy's tiers.
        for statement in (
            "UPDATE palisade.findings SET remediation_policy = NULL WHERE id = :f",
            "UPDATE palisade.findings SET remediation_policy = 'bod-26-04' WHERE id = :f",
        ):
            with pytest.raises(DBAPIError, match="check constraint"):
                attempt(statement, f=uuid.UUID(weak))
    finally:
        engine.dispose()


def test_another_tenant_sees_none_of_them(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    gvmd: FakeGmp,
    migrator_engine: Engine,
) -> None:
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)
    other = create_tenant(migrator_engine, "other-org")
    outsider = create_user(
        db_app,
        "olga@example.com",
        role=Role.SECURITY_ENGINEER,
        tenant_id=other,
        mfa_enabled=True,
        mfa_secret=b"x",
    )
    headers = bearer(session_token(db_app, outsider))
    page = db_client.get("/api/v1/vulnerabilities?status=all", headers=headers).json()
    assert page["items"] == []
    assert page["total"] == 0


# --- results without a CVE (ADR-0020) ---------------------------------------------------------


def test_a_result_without_a_cve_is_a_finding_with_a_deadline_of_its_own(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    assets = _wazuh_assets(db_client, eng)
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)

    weak = _weaknesses(db_client, eng)["Weak RDP encryption"]
    assert (weak["kind"], weak["cve"], weak["package_name"]) == ("network_weakness", None, None)
    assert (weak["severity"], weak["score"], weak["asset_id"]) == ("medium", 4.3, assets[DC01])
    assert weak["network"]["port_label"] == "3389/tcp"
    # Exposure not set counts as internal here, not exposed, and says so: medium internal is
    # 90 days. (A CVE on the same host gets BOD 26-04's stricter assumption.)
    assert (weak["remediation_tier"], weak["remediation_policy"]) == ("90d", "adr-0020")
    assert weak["remediation_basis"] == (
        "no CVE · internal (assumed: exposure not set) · medium (4.3)"
    )
    # Listed beside the CVE findings, counted with them, and found by its test's name.
    every = db_client.get("/api/v1/vulnerabilities", headers=eng).json()
    assert every["total"] == 4
    assert every["open"]["medium"] >= 1
    assert [
        v["id"] for v in db_client.get("/api/v1/vulnerabilities?q=RDP", headers=eng).json()["items"]
    ] == [weak["id"]]
    detail = db_client.get(f"/api/v1/vulnerabilities/{weak['id']}", headers=eng).json()
    assert [e["kind"] for e in detail["events"]] == ["opened"]
    # In the remediation view it is its test's own group, with no CVEs.
    groups = db_client.get(
        "/api/v1/vulnerabilities/by-package?kind=network_weakness", headers=eng
    ).json()["items"]
    assert [(g["package_name"], g["cve_count"], g["hosts"]) for g in groups] == [
        ("Weak RDP encryption", 0, [DC01])
    ]

    # An engineer says the host is internet-facing: the deadline tightens to 60 days.
    marked = db_client.put(
        f"/api/v1/assets/{assets[DC01]}/exposure", headers=eng, json={"exposure": "exposed"}
    )
    assert marked.status_code == 200, marked.text
    weak = _weaknesses(db_client, eng)["Weak RDP encryption"]
    assert (weak["remediation_tier"], weak["remediation_policy"]) == ("60d", "adr-0020")
    assert weak["remediation_basis"] == "no CVE · publicly exposed · medium (4.3)"


def test_a_result_without_a_cve_resolves_and_reopens_like_any_network_finding(
    db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    task = _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)

    gvmd.rescan(task, [DC01], [result(DC01, [LOG4SHELL], port="8443/tcp", severity=10.0)])
    assert _sync(db_client, eng, integration)["vulnerabilities"]["resolved"] == 1
    assert _weaknesses(db_client, eng, "&status=resolved")["Weak RDP encryption"]["resolved_at"]

    gvmd.rescan(
        task, [DC01], [result(DC01, [], port="3389/tcp", severity=4.3, name="Weak RDP encryption")]
    )
    assert _sync(db_client, eng, integration)["vulnerabilities"]["reopened"] == 1
    assert _weaknesses(db_client, eng)["Weak RDP encryption"]["status"] == "open"


def test_accepting_the_risk_of_a_result_without_a_cve_names_its_test(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str], gvmd: FakeGmp
) -> None:
    _scan(gvmd)
    integration = _register(db_client, eng, gvmd)
    _pin(db_client, eng, integration)
    _sync(db_client, eng, integration)
    finding = _weaknesses(db_client, eng)["Weak RDP encryption"]["id"]
    asked = db_client.post(
        f"/api/v1/vulnerabilities/{finding}/exceptions",
        headers=eng,
        json={"reason": "Legacy jump host, replaced in the January refresh.", "days": 60},
    )
    assert asked.status_code == 202, asked.text
    assert asked.json()["target_label"].startswith("Weak RDP encryption on ")
    approved = db_client.post(
        f"/api/v1/approvals/{asked.json()['id']}/approve", headers=manager, json={}
    )
    assert approved.status_code == 200, approved.text
    (listed,) = db_client.get("/api/v1/exceptions", headers=eng).json()["items"]
    assert (listed["cve"], listed["title"], listed["port"]) == (
        None,
        "Weak RDP encryption",
        "3389/tcp",
    )
