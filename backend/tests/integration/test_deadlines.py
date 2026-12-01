"""Remediation deadlines under CISA BOD 26-04 (ADR-0013), end to end against the database.

Findings arrive from a stand-in Wazuh; the public feeds come from a stand-in fetch serving real
CISA data (tests/data/intel) and FIRST's documented EPSS shape. The rules under test: every open
finding has a deadline from the four facts, unknown facts are taken as the riskier answer, a
person's exposure decision is audited and moves the deadlines, a feed failure leaves the others
and what is stored alone, and a shrunken KEV catalog is refused.
"""

from __future__ import annotations

import io
import json
import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from app import cli
from app.intel import feeds
from app.intel.feeds import FeedError, NotFound
from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.services.audit import AuditAction
from app.services.intel import IntelService
from tests.conftest import make_settings
from tests.fake_wazuh import FakeWazuh, agent, running_fake_wazuh, vuln
from tests.helpers import audit_entries, bearer, create_user, session_token

pytestmark = [pytest.mark.security, pytest.mark.db]

DATA = Path(__file__).parent.parent / "data" / "intel"
LOG4SHELL = "CVE-2021-44228"  # in KEV since 2021-12-10; CISA: automatable, total control
REGRESSHION = "CVE-2024-6387"  # not in KEV; CISA: poc, not automatable, total control
UNSCORED = "CVE-2023-0286"  # no Vulnrichment record in the stand-in


def _headers(app: FastAPI, email: str, role: Role):  # type: ignore[no-untyped-def]
    user = create_user(
        app, email, role=role, tenant_id=LAB_TENANT_ID, mfa_enabled=True, mfa_secret=b"x"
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
            vuln("001", LOG4SHELL, "log4j", "2.14.1", severity="Critical", score=10.0),
            vuln("001", REGRESSHION, "openssh-server", "8.7p1", severity="High", score=8.1),
            vuln("001", UNSCORED, "openssl", "3.0.7", severity="High", score=7.4),
        ]
        yield server


class Feeds:
    """A stand-in for CISA and FIRST: real CISA data, invented EPSS values."""

    def __init__(self) -> None:
        self.kev = json.loads((DATA / "kev-sample.json").read_bytes())
        self.fail: set[str] = set()
        self.urls: list[str] = []

    def __call__(self, url: str, max_bytes: int) -> bytes:
        self.urls.append(url)
        host = url.split("/")[2]
        if host in self.fail or ("vulnrichment" in url and "vulnrichment" in self.fail):
            raise FeedError(f"{host} timed out")
        if url.endswith("known_exploited_vulnerabilities.json"):
            return json.dumps(self.kev).encode()
        if "/vulnrichment/" in url:
            cve = url.rsplit("/", 1)[1].removesuffix(".json")
            record = DATA / f"vulnrichment-{cve}.json"
            if not record.exists():
                raise NotFound(f"{host}: not found")
            return record.read_bytes()
        if host == "api.first.org":
            asked = url.split("cve=")[1].split("&")[0].split(",")
            return json.dumps(
                {
                    "status": "OK",
                    "data": [
                        {"cve": c, "epss": "0.944", "percentile": "0.999", "date": "2026-11-30"}
                        for c in asked
                    ],
                }
            ).encode()
        raise FeedError(f"unexpected {url}")


@pytest.fixture
def stand_in() -> Feeds:
    return Feeds()


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing here reaches CISA or FIRST: an unexpected real fetch fails the test."""

    def refuse(url: str, max_bytes: int) -> bytes:
        raise AssertionError(f"a test tried to reach {url}")

    monkeypatch.setattr(feeds, "fetch", refuse)


def _service(app: FastAPI, get: Feeds) -> IntelService:
    return IntelService(app.state.session_factory, make_settings(), get=get)


def _register_and_sync(client: TestClient, headers: dict[str, str], server: FakeWazuh) -> str:
    ids = []
    for connector in ("wazuh", "wazuh_indexer"):
        created = client.post(
            "/api/v1/integrations",
            headers=headers,
            json={
                "connector": connector,
                "name": connector,
                "mode": "LIVE",
                "base_url": server.url,
                "credential": server.login,
            },
        )
        integration = created.json()["id"]
        seen = client.post(f"/api/v1/integrations/{integration}/tls/inspect", headers=headers)
        client.put(
            f"/api/v1/integrations/{integration}/tls/pin",
            headers=headers,
            json={"sha256": seen.json()["sha256"]},
        )
        synced = client.post(f"/api/v1/integrations/{integration}/sync", headers=headers)
        assert synced.status_code == 200, synced.text
        ids.append(integration)
    return ids[1]


def _by_cve(client: TestClient, headers: dict[str, str]) -> dict[str, dict]:  # type: ignore[type-arg]
    page = client.get("/api/v1/vulnerabilities?status=all", headers=headers).json()
    return {v["cve"]: v for v in page["items"]}


def _asset(client: TestClient, headers: dict[str, str]) -> str:
    assets = client.get("/api/v1/assets?q=dc01", headers=headers).json()["items"]
    return str(assets[0]["id"])


def test_a_new_finding_gets_the_strictest_deadline_until_something_is_known(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    found = _by_cve(db_client, eng)
    for v in found.values():
        assert v["remediation_tier"] == "3d"
        assert v["forensic_triage"] is False
        assert "publicly exposed (assumed: exposure not set)" in v["remediation_basis"]
        assert "automatable (assumed: not scored by CISA)" in v["remediation_basis"]
        assert v["kev"] is False
        assert v["epss"] is None
        opened = v["opened_at"].replace("Z", "+00:00")
        due = v["due_at"].replace("Z", "+00:00")
        from datetime import datetime

        assert datetime.fromisoformat(due) - datetime.fromisoformat(opened) == timedelta(days=3)


def test_the_feeds_set_each_deadline_from_cisas_facts(
    db_client: TestClient, db_app: FastAPI, eng: dict[str, str], wazuh: FakeWazuh, stand_in: Feeds
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    run = _service(db_app, stand_in).refresh()
    assert run.failed == []
    assert run.kev.startswith("catalog 2026.11.27, 3 entries")
    assert "CISA has scored 2 of them" in run.vulnrichment
    found = _by_cve(db_client, eng)

    log4shell = found[LOG4SHELL]
    assert log4shell["kev"] is True
    assert log4shell["kev_date_added"] == "2021-12-10"
    assert log4shell["kev_ransomware"] is True
    assert log4shell["remediation_tier"] == "3d_triage"
    assert log4shell["forensic_triage"] is True
    assert "in KEV since 2021-12-10" in log4shell["remediation_basis"]
    assert log4shell["epss"] == pytest.approx(0.944)

    # Not in KEV, CISA says not automatable but total control; exposure still unknown.
    regresshion = found[REGRESSHION]
    assert (regresshion["kev"], regresshion["remediation_tier"]) == (False, "14d")
    assert "not automatable" in regresshion["remediation_basis"]
    assert "(assumed: not scored" not in regresshion["remediation_basis"]

    # No CISA record: still the riskier answer, and said so.
    assert found[UNSCORED]["remediation_tier"] == "3d"
    assert "(assumed: not scored by CISA)" in found[UNSCORED]["remediation_basis"]

    # The most urgent first.
    page = db_client.get("/api/v1/vulnerabilities", headers=eng).json()
    assert page["items"][0]["cve"] in (LOG4SHELL, UNSCORED)
    assert page["open"]["forensic_triage"] == 1
    assert page["open"]["in_kev"] == 1
    kev_only = db_client.get("/api/v1/vulnerabilities?kev=true", headers=eng).json()
    assert [v["cve"] for v in kev_only["items"]] == [LOG4SHELL]
    triage = db_client.get("/api/v1/vulnerabilities?tier=3d_triage", headers=eng).json()
    assert [v["cve"] for v in triage["items"]] == [LOG4SHELL]
    groups = db_client.get("/api/v1/vulnerabilities/by-package", headers=eng).json()["items"]
    assert groups[0]["package_name"] == "log4j"
    assert groups[0]["kev"] is True
    assert groups[0]["forensic_triage"] == 1

    status = db_client.get("/api/v1/vulnerabilities/intelligence", headers=eng).json()
    feeds_by_name = {f["feed"]: f for f in status["feeds"]}
    assert feeds_by_name["kev"]["version"] == "2026.11.27"
    assert feeds_by_name["kev"]["detail"] == "read from www.cisa.gov"
    assert feeds_by_name["epss"]["version"] == "2026-11-30"


def test_a_persons_exposure_decision_moves_the_deadlines_and_is_audited(
    db_client: TestClient, db_app: FastAPI, eng: dict[str, str], wazuh: FakeWazuh, stand_in: Feeds
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    _service(db_app, stand_in).refresh()
    asset = _asset(db_client, eng)

    internal = db_client.put(
        f"/api/v1/assets/{asset}/exposure",
        headers=eng,
        json={"exposure": "internal", "reason": "behind the VPN only"},
    )
    assert internal.status_code == 200, internal.text
    assert internal.json()["exposure"] == "internal"
    assert internal.json()["exposure_set_by"] == "erin@example.com"
    found = _by_cve(db_client, eng)
    # Internal, not in KEV, not automatable, total control: fix at the next system upgrade.
    assert (found[REGRESSHION]["remediation_tier"], found[REGRESSHION]["due_at"]) == (
        "upgrade",
        None,
    )
    # KEV with total control stays at three days with forensic triage, exposed or not.
    assert found[LOG4SHELL]["remediation_tier"] == "3d_triage"
    entry = audit_entries(db_app, AuditAction.ASSET_EXPOSURE_SET)[-1]
    assert entry.details["from"] == "unknown"
    assert entry.details["to"] == "internal"
    assert entry.details["reason"] == "behind the VPN only"

    db_client.put(f"/api/v1/assets/{asset}/exposure", headers=eng, json={"exposure": "exposed"})
    assert _by_cve(db_client, eng)[REGRESSHION]["remediation_tier"] == "14d"


@pytest.mark.parametrize("role", [Role.AUDITOR, Role.ADMINISTRATOR, Role.EXECUTIVE])
def test_only_roles_that_manage_assets_set_exposure(
    db_client: TestClient, db_app: FastAPI, eng: dict[str, str], wazuh: FakeWazuh, role: Role
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    asset = _asset(db_client, eng)
    other = _headers(db_app, f"{role.value.lower()}@example.com", role)
    refused = db_client.put(
        f"/api/v1/assets/{asset}/exposure", headers=other, json={"exposure": "internal"}
    )
    assert refused.status_code == 403


def test_exposure_takes_only_a_decision(
    db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    asset = _asset(db_client, eng)
    for body in ({"exposure": "unknown"}, {"exposure": "maybe"}, {"exposure": "internal", "x": 1}):
        assert (
            db_client.put(f"/api/v1/assets/{asset}/exposure", headers=eng, json=body).status_code
            == 422
        )
    missing = db_client.put(
        f"/api/v1/assets/{uuid.uuid4()}/exposure", headers=eng, json={"exposure": "internal"}
    )
    assert missing.status_code == 404


def test_overdue_findings_are_counted_and_filtered(
    db_client: TestClient,
    db_app: FastAPI,
    migrator_engine: Engine,
    eng: dict[str, str],
    wazuh: FakeWazuh,
    stand_in: Feeds,
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    with migrator_engine.begin() as conn:  # the finding opened ten days ago
        conn.execute(
            text(
                "UPDATE palisade.findings SET opened_at = now() - interval '10 days' "
                "WHERE id IN (SELECT finding_id FROM palisade.finding_vulnerability "
                "WHERE cve = :c)"
            ),
            {"c": LOG4SHELL},
        )
    _service(db_app, stand_in).refresh()
    page = db_client.get("/api/v1/vulnerabilities?overdue=true", headers=eng).json()
    assert [v["cve"] for v in page["items"]] == [LOG4SHELL]
    assert page["open"]["overdue"] == 1


def test_a_feed_that_fails_leaves_the_others_and_what_is_stored(
    db_client: TestClient, db_app: FastAPI, eng: dict[str, str], wazuh: FakeWazuh, stand_in: Feeds
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    service = _service(db_app, stand_in)
    service.refresh()
    stand_in.fail = {"www.cisa.gov", "raw.githubusercontent.com"}
    run = service.refresh(force=True)
    assert run.failed == ["kev", "vulnrichment"]
    assert run.epss.startswith("scores for 3")
    found = _by_cve(db_client, eng)
    assert found[LOG4SHELL]["kev"] is True  # kept from the last good read
    assert found[LOG4SHELL]["remediation_tier"] == "3d_triage"
    status = db_client.get("/api/v1/vulnerabilities/intelligence", headers=eng).json()
    kev = next(f for f in status["feeds"] if f["feed"] == "kev")
    assert "www.cisa.gov timed out; raw.githubusercontent.com timed out" in kev["detail"]
    assert kev["version"] == "2026.11.27"


def test_a_shrunken_kev_catalog_is_refused_and_a_delisting_is_applied(
    db_client: TestClient, db_app: FastAPI, eng: dict[str, str], wazuh: FakeWazuh, stand_in: Feeds
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    # Ten entries: the three real ones and seven invented for this test.
    extra = [dict(stand_in.kev["vulnerabilities"][1], cveID=f"CVE-2099-{n:05d}") for n in range(7)]
    stand_in.kev["vulnerabilities"] += extra
    stand_in.kev["count"] = 10
    service = _service(db_app, stand_in)
    service.refresh()

    # A catalog that lost half its entries is refused: nothing leaves KEV.
    stand_in.kev["vulnerabilities"] = stand_in.kev["vulnerabilities"][5:]
    stand_in.kev["count"] = 5
    run = service.refresh(force=True)
    assert "kev" in run.failed
    assert "refused: 5 entries" in run.kev
    assert _by_cve(db_client, eng)[LOG4SHELL]["kev"] is True

    # One entry gone (nine of ten) is a real change: that CVE leaves KEV.
    stand_in.kev["vulnerabilities"] = [
        v for v in json.loads((DATA / "kev-sample.json").read_bytes())["vulnerabilities"][1:]
    ] + extra
    stand_in.kev["count"] = 9
    run = service.refresh(force=True)
    assert run.kev.endswith("1 no longer listed")
    found = _by_cve(db_client, eng)
    assert found[LOG4SHELL]["kev"] is False
    assert found[LOG4SHELL]["remediation_tier"] == "3d"  # exposure unknown, automatable, total


def test_cve_ids_from_the_future_are_never_asked_about(
    db_client: TestClient, db_app: FastAPI, eng: dict[str, str], wazuh: FakeWazuh, stand_in: Feeds
) -> None:
    wazuh.vulnerabilities = [*wazuh.vulnerabilities, vuln("001", "CVE-2099-90001", "fixture")]  # type: ignore[list-item]
    _register_and_sync(db_client, eng, wazuh)
    _service(db_app, stand_in).refresh()
    assert not [u for u in stand_in.urls if "CVE-2099" in u]
    assert _by_cve(db_client, eng)["CVE-2099-90001"]["remediation_tier"] == "3d"


def test_the_cli_refreshes_and_says_what_happened(
    db_client: TestClient,
    db_app: FastAPI,
    eng: dict[str, str],
    wazuh: FakeWazuh,
    stand_in: Feeds,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _register_and_sync(db_client, eng, wazuh)
    monkeypatch.setattr(feeds, "fetch", stand_in)
    out = io.StringIO()
    code = cli.main(["refresh-intel"], settings=make_settings(), out=out)
    assert code == 0, out.getvalue()
    assert "KEV: catalog 2026.11.27" in out.getvalue()
    assert _by_cve(db_client, eng)[LOG4SHELL]["remediation_tier"] == "3d_triage"


def test_the_worker_works_deadlines_out_with_the_feeds_off(
    db_client: TestClient, db_app: FastAPI, eng: dict[str, str], wazuh: FakeWazuh
) -> None:
    from app import worker
    from app.core.config import DbRole
    from app.db.session import build_engine, build_session_factory

    _register_and_sync(db_client, eng, wazuh)
    settings = make_settings()
    engine = build_engine(settings, DbRole.APP)
    try:
        run = worker.refresh_intel(engine, build_session_factory(engine), settings)
    finally:
        engine.dispose()
    assert run is not None
    assert (run.kev, run.epss) == ("off", "off")
