"""FedRAMP evaluation and the VER reports (ADR-0022), end to end against the stand-in Greenbone.

Every report the tests make is checked against FedRAMP's own JSON Schemas of 2026-06-24 when
they are vendored (tests/fixtures/fedramp); the structure is asserted field by field either way.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app.models.user import Role
from app.services.audit import AuditAction
from tests.fake_gmp import FakeGmp, running_fake_gmp
from tests.fedramp_schemas import errors
from tests.helpers import LAB_TENANT_ID, audit_entries
from tests.integration.test_greenbone_connector import (
    DC01,
    HTTP2_DOS_CVE,
    LOG4SHELL,
    _headers,
    _pin,
    _register,
    _scan,
    _sync,
    _weaknesses,
)

pytestmark = [pytest.mark.db]

PACKAGE = "https://trust.example.com/fedramp/certification-package-overview.json"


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


def _synced(client: TestClient, eng: dict[str, str], gvmd: FakeGmp) -> tuple[str, str]:
    task = _scan(gvmd)
    integration = _register(client, eng, gvmd)
    _pin(client, eng, integration)
    _sync(client, eng, integration)
    return task, integration


def _configure(client: TestClient, manager: dict[str, str], cls: str = "C") -> None:
    saved = client.put(
        "/api/v1/fedramp/settings",
        headers=manager,
        json={"certification_class": cls, "package_uri": PACKAGE},
    )
    assert saved.status_code == 200, saved.text


def _by_cve(client: TestClient, eng: dict[str, str], cve: str = LOG4SHELL) -> str:
    page = client.get(f"/api/v1/vulnerabilities?cve={cve}", headers=eng).json()
    return str(page["items"][0]["id"])


def _evaluate(client: TestClient, eng: dict[str, str], finding: str, **body: Any) -> Any:
    payload = {"internet_reachable": True, "likely_exploitable": True, "pain": 4} | body
    return client.post(f"/api/v1/vulnerabilities/{finding}/evaluations", headers=eng, json=payload)


def _report(client: TestClient, headers: dict[str, str], kind: str, query: str = "") -> Any:
    response = client.get(f"/api/v1/fedramp/reports/{kind}{query}", headers=headers)
    assert response.status_code == 200, response.text
    assert response.headers["content-disposition"].startswith(
        f'attachment; filename="fedramp-{kind}-'
    )
    document = json.loads(response.text)
    assert errors(kind, document) == []
    return document


def _by_id(entries: list[dict[str, Any]], finding: str) -> dict[str, Any]:
    return next(e for e in entries if e["providerTrackingId"] == f"PF-{finding}")


def _sql(engine: Engine, sql: str, **params: object) -> None:
    with engine.begin() as conn:
        conn.execute(text(sql), params)


def _backdated_evaluation(
    engine: Engine, finding: str, when: datetime, *, pain: int, lev: bool = True, irv: bool = True
) -> None:
    """An evaluation made in the past: the only way to test clocks, since none can be edited."""
    _sql(
        engine,
        "INSERT INTO palisade.finding_evaluations (id, tenant_id, finding_id, evaluated_at, "
        "evaluated_by_id, evaluated_by_label, internet_reachable, likely_exploitable, pain, "
        "false_positive, mitigation) VALUES (:id, :t, :f, :at, :by, 'Erin', :irv, :lev, :pain, "
        "false, 'none')",
        id=uuid.uuid4(), t=LAB_TENANT_ID, f=uuid.UUID(finding), at=when, by=uuid.uuid4(),
        irv=irv, lev=lev, pain=pain,
    )  # fmt: skip


# --- evaluation -----------------------------------------------------------------------------


def test_an_engineer_evaluates_a_finding_and_every_evaluation_is_kept(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], gvmd: FakeGmp
) -> None:
    _synced(db_client, eng, gvmd)
    finding = _by_cve(db_client, eng)

    empty = db_client.get(f"/api/v1/vulnerabilities/{finding}/evaluations", headers=eng).json()
    assert empty["items"] == []
    suggestion = empty["suggestion"]
    assert suggestion["internet_reachable"] is False
    assert "exposure is not set" in suggestion["internet_reachable_why"]
    assert suggestion["likely_exploitable"] is False  # not in KEV in this database

    first = _evaluate(
        db_client,
        eng,
        finding,
        pain=5,
        potential_agency_impact="Remote code execution on the web tier could expose every "
        "agency's session data.",
        next_reduction_at=(datetime.now(UTC) + timedelta(days=1)).isoformat(),
        next_reduction_target=3,
    )
    assert first.status_code == 201, first.text
    assert first.json()["evaluated_by"]
    second = _evaluate(db_client, eng, finding, pain=3, mitigation="partial")
    assert second.status_code == 201, second.text

    history = db_client.get(f"/api/v1/vulnerabilities/{finding}/evaluations", headers=eng).json()
    assert [e["pain"] for e in history["items"]] == [5, 3]
    assert history["items"][-1]["mitigation"] == "partial"
    entries = audit_entries(db_app, AuditAction.FINDING_EVALUATED)
    assert [e.details["pain"] for e in entries] == [5, 3]
    assert {e.resource_id for e in entries} == {finding}


def test_evaluations_are_checked_and_permanent(
    db_client: TestClient,
    db_app: FastAPI,
    eng: dict[str, str],
    gvmd: FakeGmp,
    migrator_engine: Engine,
) -> None:
    _synced(db_client, eng, gvmd)
    finding = _by_cve(db_client, eng)

    def code(response: Any) -> str:
        assert response.status_code == 422, response.text
        return str(response.json()["error"]["code"])

    assert code(_evaluate(db_client, eng, finding, pain=None)) == "pain_required"
    assert code(_evaluate(db_client, eng, finding, false_positive=True)) == "false_positive_unrated"
    later = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    assert code(_evaluate(db_client, eng, finding, next_reduction_at=later)) == (
        "next_reduction_incomplete"
    )
    assert (
        code(_evaluate(db_client, eng, finding, next_reduction_at=later, next_reduction_target=4))
        == "next_reduction_not_lower"
    )
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    assert (
        code(_evaluate(db_client, eng, finding, next_reduction_at=past, next_reduction_target=2))
        == "next_reduction_past"
    )
    assert _evaluate(db_client, eng, finding, pain=6).status_code == 422
    assert _evaluate(db_client, eng, finding, extra="nope").status_code == 422
    missing = db_client.post(
        f"/api/v1/vulnerabilities/{uuid.uuid4()}/evaluations",
        headers=eng,
        json={"internet_reachable": False, "likely_exploitable": False, "pain": 1},
    )
    assert missing.status_code == 404

    # Reading is for anyone who reads vulnerabilities; evaluating needs vulnerabilities:triage.
    auditor = _headers(db_app, "ari@example.com", Role.AUDITOR)
    assert (
        db_client.get(f"/api/v1/vulnerabilities/{finding}/evaluations", headers=auditor).status_code
        == 200
    )
    assert _evaluate(db_client, auditor, finding).status_code == 403
    analyst = _headers(db_app, "ana@example.com", Role.SECURITY_ANALYST)
    assert _evaluate(db_client, analyst, finding).status_code == 403

    false_positive = _evaluate(
        db_client, eng, finding, pain=None, false_positive=True,
        notes="The vulnerable class is not on the classpath.",
    )  # fmt: skip
    assert false_positive.status_code == 201, false_positive.text

    # Not even the owner can rewrite or remove one: a new evaluation is the only correction.
    for statement in (
        "UPDATE palisade.finding_evaluations SET pain = 1",
        "DELETE FROM palisade.finding_evaluations",
    ):
        with pytest.raises(DBAPIError, match="evaluations are permanent records"):
            _sql(migrator_engine, statement)


# --- settings -------------------------------------------------------------------------------


def test_settings_need_reports_configure_and_an_https_link(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], manager: dict[str, str]
) -> None:
    fresh = db_client.get("/api/v1/fedramp/settings", headers=manager).json()
    assert fresh["configured"] is False
    assert fresh["certification_class"] == "C"
    body = {"certification_class": "D", "package_uri": PACKAGE}
    assert db_client.put("/api/v1/fedramp/settings", headers=eng, json=body).status_code == 403
    auditor = _headers(db_app, "ari@example.com", Role.AUDITOR)
    assert db_client.put("/api/v1/fedramp/settings", headers=auditor, json=body).status_code == 403
    for bad in ("http://trust.example.com/x.json", "javascript:alert(1)", "https://a b"):
        response = db_client.put(
            "/api/v1/fedramp/settings",
            headers=manager,
            json={"certification_class": "C", "package_uri": bad},
        )
        assert response.status_code == 422, bad
    assert (
        db_client.put(
            "/api/v1/fedramp/settings",
            headers=manager,
            json={"certification_class": "E", "package_uri": PACKAGE},
        ).status_code
        == 422
    )

    saved = db_client.put("/api/v1/fedramp/settings", headers=manager, json=body).json()
    assert (saved["configured"], saved["certification_class"]) == (True, "D")
    assert saved["package_uri"] == PACKAGE
    (entry,) = audit_entries(db_app, AuditAction.FEDRAMP_SETTINGS_CHANGED)
    assert entry.details == {"certification_class": "D", "package_uri": PACKAGE}


# --- reports --------------------------------------------------------------------------------


def test_the_detail_report_carries_each_evaluation(
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    gvmd: FakeGmp,
    migrator_engine: Engine,
) -> None:
    _synced(db_client, eng, gvmd)
    refused = db_client.get("/api/v1/fedramp/reports/vdt", headers=manager)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "fedramp_not_configured"
    _configure(db_client, manager)
    finding = _by_cve(db_client, eng)
    weak = _weaknesses(db_client, eng)["Weak RDP encryption"]["id"]

    # Rated PAIN-4 ten days ago, likely exploitable and internet-reachable: Class C allows 4
    # days, so it is overdue. Then partially mitigated today, down to PAIN-2.
    _backdated_evaluation(migrator_engine, finding, datetime.now(UTC) - timedelta(days=10), pain=4)
    report = _report(db_client, manager, "vdt")
    assert report["certificationPackageOverviewUri"] == PACKAGE
    assert set(report["reportPeriod"]) == {"from", "to"}
    entry = _by_id(report["vulnerabilities"], finding)
    assert entry["detection"]["detectionSource"].startswith("Greenbone (OpenVAS) (")
    assert entry["vulnerabilityDescription"].startswith(f"{LOG4SHELL}: ")
    assert (entry["isLikelyExploitable"], entry["isInternetReachable"]) == (True, True)
    assert entry["currentRating"] == 4
    assert entry["overdueStatus"]["isOverdue"] is True
    assert "Class C allows 4 days from evaluation" in entry["overdueStatus"]["explanation"]
    assert "painReductionEvents" not in entry

    lowered = _evaluate(db_client, eng, finding, pain=2, mitigation="partial")
    assert lowered.status_code == 201, lowered.text
    entry = _by_id(_report(db_client, manager, "vdt")["vulnerabilities"], finding)
    assert entry["currentRating"] == 2
    assert [e["rating"] for e in entry["painReductionEvents"]] == [2]
    assert entry["overdueStatus"] == {"isOverdue": False}  # the clock restarts at PAIN-2
    assert entry["finalDisposition"] == "Partially Mitigated"
    assert entry["evaluationCompletedAt"] < entry["painReductionEvents"][0]["reducedAt"]

    # Not evaluated yet: reported, and said so, with no rating invented for it.
    unrated = _by_id(_report(db_client, manager, "vdt")["vulnerabilities"], weak)
    assert "currentRating" not in unrated
    assert "evaluationCompletedAt" not in unrated
    assert "Not yet evaluated" in unrated["supplementaryRiskInformation"]
    assert "names no CVE" in unrated["supplementaryRiskInformation"]


def test_a_false_positive_has_no_rating_and_a_fixed_one_is_remediated(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str], gvmd: FakeGmp
) -> None:
    task, integration = _synced(db_client, eng, gvmd)
    _configure(db_client, manager)
    weak = _weaknesses(db_client, eng)["Weak RDP encryption"]["id"]
    on_web01 = _by_cve(db_client, eng, HTTP2_DOS_CVE)
    on_dc01 = _by_cve(db_client, eng)
    assert _evaluate(
        db_client, eng, weak, pain=None, false_positive=True, internet_reachable=False,
        likely_exploitable=False, notes="NLA is enforced by group policy; the test misread it.",
    ).status_code == 201  # fmt: skip
    entry = _by_id(_report(db_client, manager, "vdt")["vulnerabilities"], weak)
    assert entry["finalDisposition"] == "False Positive"
    assert "currentRating" not in entry
    assert "overdueStatus" not in entry
    assert "NLA is enforced" in entry["supplementaryRiskInformation"]

    # dc01 rescanned clean: its findings are remediated, and stay in the report for the period.
    gvmd.rescan(task, [DC01], [])
    _sync(db_client, eng, integration)
    report = _report(db_client, manager, "vdt")
    assert _by_id(report["vulnerabilities"], weak)["finalDisposition"] == "Remediated"
    assert _by_id(report["vulnerabilities"], on_dc01)["finalDisposition"] == "Remediated"
    assert "finalDisposition" not in _by_id(report["vulnerabilities"], on_web01)


def test_accepted_vulnerabilities_go_to_their_own_report_with_why(
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    gvmd: FakeGmp,
    migrator_engine: Engine,
) -> None:
    _synced(db_client, eng, gvmd)
    _configure(db_client, manager)
    weak = _weaknesses(db_client, eng)["Weak RDP encryption"]["id"]
    finding = _by_cve(db_client, eng)

    asked = db_client.post(
        f"/api/v1/vulnerabilities/{weak}/exceptions",
        headers=eng,
        json={"reason": "Jump host replaced in the January hardware refresh.", "days": 60},
    )
    assert asked.status_code == 202, asked.text
    approved = db_client.post(
        f"/api/v1/approvals/{asked.json()['id']}/approve", headers=manager, json={}
    )
    assert approved.status_code == 200, approved.text
    # Evaluated 200 days ago and never brought down: categorized as accepted (VER-TFR-MAV).
    _backdated_evaluation(
        migrator_engine, finding, datetime.now(UTC) - timedelta(days=200), pain=3, lev=False
    )

    accepted = _report(db_client, manager, "avi")["acceptedVulnerabilities"]
    by_id = {a["vulnerabilityDetail"]["providerTrackingId"]: a for a in accepted}
    assert set(by_id) == {f"PF-{weak}", f"PF-{finding}"}
    assert "Jump host replaced" in by_id[f"PF-{weak}"]["acceptanceRationale"]
    assert "approved by" in by_id[f"PF-{weak}"]["acceptanceRationale"]
    assert "within 192 days of evaluation" in by_id[f"PF-{finding}"]["acceptanceRationale"]
    assert by_id[f"PF-{finding}"]["vulnerabilityDetail"]["currentRating"] == 3

    detail = _report(db_client, manager, "vdt", "?from=2026-01-01T00:00:00Z")["vulnerabilities"]
    assert {f"PF-{weak}", f"PF-{finding}"}.isdisjoint(e["providerTrackingId"] for e in detail)


def test_each_report_continues_from_the_last_and_is_audited(
    db_app: FastAPI,
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    gvmd: FakeGmp,
) -> None:
    _synced(db_client, eng, gvmd)
    _configure(db_client, manager)
    first = _report(db_client, manager, "vdt")["reportPeriod"]
    second = _report(db_client, manager, "vdt")["reportPeriod"]
    assert second["from"] == first["to"]  # all activity since the previous report
    # A chosen period is a one-off: it does not move where the next report starts.
    _report(db_client, manager, "vdt", "?from=2026-11-01T00:00:00Z")
    third = _report(db_client, manager, "vdt")["reportPeriod"]
    assert third["from"] == second["to"]
    # Each kind has its own: the first AVI covers the last month.
    avi = _report(db_client, manager, "avi")["reportPeriod"]
    assert avi["from"] < first["from"] or avi["from"] != second["to"]
    settings = db_client.get("/api/v1/fedramp/settings", headers=manager).json()
    assert settings["vdt_reported_to"] is not None
    assert settings["avi_reported_to"] is not None
    assert settings["unevaluated"] == 4

    bad = db_client.get(
        "/api/v1/fedramp/reports/vdt?from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z",
        headers=manager,
    )
    assert bad.status_code == 422
    assert (
        db_client.get(
            "/api/v1/fedramp/reports/vdt?from=2026-12-01T00:00:00", headers=manager
        ).status_code
        == 422
    )  # a time without a zone is refused
    assert db_client.get("/api/v1/fedramp/reports/poam", headers=manager).status_code == 422
    assert db_client.get("/api/v1/fedramp/reports/vdt", headers=eng).status_code == 403

    entries = [
        e for e in audit_entries(db_app, AuditAction.REPORT_EXPORTED)
        if e.resource_id.startswith("fedramp-")
    ]  # fmt: skip
    assert [e.resource_id for e in entries] == ["fedramp-vdt"] * 4 + ["fedramp-avi"]
    assert [e.details["continues_previous"] for e in entries] == [True, True, False, True, True]


def test_simulated_findings_only_for_a_demo_and_always_marked(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str]
) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "openvas", "name": "Greenbone (simulated)", "mode": "SIMULATED"},
    ).json()
    _sync(db_client, eng, created["id"])
    _configure(db_client, manager)
    assert _report(db_client, manager, "vdt", "?from=2026-01-01T00:00:00Z")["vulnerabilities"] == []
    assert db_client.get("/api/v1/fedramp/settings", headers=manager).json()["unevaluated"] == 0

    # Asked for, for a demo: every entry is marked, and the next real report is not moved.
    demo = _report(db_client, manager, "vdt", "?include_simulated=true")["vulnerabilities"]
    assert demo
    assert all(e["providerTrackingId"].startswith("PF-SIM-") for e in demo)
    assert all(
        e["supplementaryRiskInformation"].startswith("SIMULATED data for a demo") for e in demo
    )
    settings = db_client.get("/api/v1/fedramp/settings", headers=manager).json()
    assert settings["vdt_reported_to"] is None
