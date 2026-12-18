"""The POA&M in NIST OSCAL 1.2.3 (ADR-0021), end to end against the stand-in Greenbone, and
every document checked against NIST's own schema (tests/fixtures/oscal)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.models.user import Role
from app.services.audit import AuditAction
from tests.fake_gmp import FakeGmp, result, running_fake_gmp
from tests.helpers import audit_entries
from tests.integration.test_greenbone_connector import (
    DC01,
    LOG4SHELL,
    WEB01,
    _headers,
    _pin,
    _register,
    _scan,
    _sync,
    _weaknesses,
)
from tests.oscal import errors

pytestmark = [pytest.mark.db]

POAM = "/api/v1/reports/poam"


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


def _export(client: TestClient, headers: dict[str, str], query: str = "") -> dict[str, Any]:
    response = client.get(f"{POAM}{query}", headers=headers)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/json"
    assert response.headers["content-disposition"].startswith('attachment; filename="poam-')
    document = json.loads(response.text)
    assert errors(document) == []  # valid OSCAL 1.2.3, by NIST's schema
    return document["plan-of-action-and-milestones"]


def _by_title(poam: dict[str, Any]) -> dict[str, dict[str, Any]]:
    risks = {r["uuid"]: r for r in poam["risks"]}
    out = {}
    for item in poam["poam-items"]:
        out[item["title"]] = {"item": item, "risk": risks[item["related-risks"][0]["risk-uuid"]]}
    return out


def _props(thing: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in thing.get("props", [])}


def _synced(client: TestClient, eng: dict[str, str], gvmd: FakeGmp) -> tuple[str, str]:
    task = _scan(gvmd)
    integration = _register(client, eng, gvmd)
    _pin(client, eng, integration)
    _sync(client, eng, integration)
    return task, integration


def test_the_poam_is_valid_oscal_with_one_item_per_finding(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str], gvmd: FakeGmp
) -> None:
    _synced(db_client, eng, gvmd)
    poam = _export(db_client, manager)

    meta = poam["metadata"]
    assert meta["oscal-version"] == "1.2.3"
    assert meta["title"].startswith("Plan of Action and Milestones: ")
    assert "SIMULATED" not in meta["title"]
    assert "claims compliance with no framework" in meta["remarks"]
    assert _props(meta)["open-items"] == "4"
    assert len(poam["poam-items"]) == len(poam["risks"]) == len(poam["observations"]) == 4

    found = _by_title(poam)
    log4shell = next(v for k, v in found.items() if k.startswith(LOG4SHELL))
    risk = log4shell["risk"]
    assert risk["status"] == "open"
    assert risk["threat-ids"] == [
        {"system": "http://cve.mitre.org", "id": f"https://www.cve.org/CVERecord?id={LOG4SHELL}"}
    ]
    assert risk["deadline"].endswith("Z")
    assert _props(risk)["deadline-policy"] == "bod-26-04"
    (milestone,) = risk["remediations"][0]["tasks"]
    assert milestone["type"] == "milestone"
    assert milestone["timing"]["on-date"]["date"] == risk["deadline"]
    assert [e["title"] for e in risk["risk-log"]["entries"]] == ["Opened"]

    # The result without a CVE is an item too, with ADR-0020's deadline and no threat id.
    weak = found[next(k for k in found if k.startswith("Weak RDP encryption on "))]
    assert "threat-ids" not in weak["risk"]
    assert _props(weak["risk"])["deadline-policy"] == "adr-0020"
    assert _props(weak["risk"])["deadline-tier"] == "90d"
    assert "names no CVE" in weak["risk"]["statement"]

    # Each observation names the tool as a component and the host as an inventory item.
    local = poam["local-definitions"]
    (component,) = local["components"]
    assert (component["type"], _props(component)["provenance"]) == ("software", "LIVE")
    hosts = {i["uuid"]: i for i in local["inventory-items"]}
    for observation in poam["observations"]:
        (subject,) = observation["subjects"]
        assert subject["subject-uuid"] in hosts
        assert observation["origins"][0]["actors"][0]["actor-uuid"] == component["uuid"]
    addresses = {_props(i).get("ipv4-address") for i in hosts.values()}
    assert {DC01, WEB01} <= addresses


def test_items_keep_their_uuids_and_the_document_gets_a_new_one(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str], gvmd: FakeGmp
) -> None:
    _synced(db_client, eng, gvmd)
    first, second = _export(db_client, manager), _export(db_client, manager)
    assert first["uuid"] != second["uuid"]  # OSCAL: a new document UUID for every export
    assert [i["uuid"] for i in first["poam-items"]] == [i["uuid"] for i in second["poam-items"]]
    assert [r["uuid"] for r in first["risks"]] == [r["uuid"] for r in second["risks"]]


def test_exceptions_are_deviations_and_fixed_findings_close(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str], gvmd: FakeGmp
) -> None:
    task, integration = _synced(db_client, eng, gvmd)
    weak = _weaknesses(db_client, eng)["Weak RDP encryption"]["id"]

    asked = db_client.post(
        f"/api/v1/vulnerabilities/{weak}/exceptions",
        headers=eng,
        json={"reason": "Jump host replaced in the January refresh.", "days": 30},
    )
    assert asked.status_code == 202, asked.text
    found = _by_title(_export(db_client, manager))
    weak_title = next(k for k in found if k.startswith("Weak RDP encryption on "))
    assert found[weak_title]["risk"]["status"] == "deviation-requested"

    approved = db_client.post(
        f"/api/v1/approvals/{asked.json()['id']}/approve", headers=manager, json={}
    )
    assert approved.status_code == 200, approved.text
    risk = _by_title(_export(db_client, manager))[weak_title]["risk"]
    assert risk["status"] == "deviation-approved"
    accepted = risk["risk-log"]["entries"][-1]
    assert accepted["status-change"] == "deviation-approved"
    assert accepted["title"] == "Risk accepted for 30 days"
    assert "Jump host replaced" in accepted["description"]
    assert "end" in accepted

    # A clean rescan of dc01 fixes everything on it: those items close, and stay in the
    # document, with the resolution in their log, for the closed window.
    gvmd.rescan(task, [DC01], [])
    assert _sync(db_client, eng, integration)["vulnerabilities"]["resolved"] >= 1
    poam = _export(db_client, manager)
    found = _by_title(poam)
    closed = found[weak_title]["risk"]
    assert closed["status"] == "closed"
    assert closed["remediations"][0]["lifecycle"] == "completed"
    # The log is in time order; a resolution is dated by the scan that proved it.
    log = closed["risk-log"]["entries"]
    assert [e["start"] for e in log] == sorted(e["start"] for e in log)
    (resolved,) = [e for e in log if e["title"] == "Resolved: no longer reported"]
    assert resolved["status-change"] == "closed"
    assert _props(found[weak_title]["item"])["status"] == "resolved"
    assert int(_props(poam["metadata"])["closed-items"]) >= 1

    # Closed items can be left out altogether.
    without = _export(db_client, manager, "?closed_days=0")
    assert weak_title not in _by_title(without)


def test_simulated_findings_only_when_asked_and_then_labelled(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str]
) -> None:
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={"connector": "openvas", "name": "Greenbone (simulated)", "mode": "SIMULATED"},
    ).json()
    _sync(db_client, eng, created["id"])

    refused = db_client.get(POAM, headers=manager)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "nothing_to_export"
    assert "SIMULATED findings are left out unless asked for" in refused.json()["error"]["message"]

    poam = _export(db_client, manager, "?include_simulated=true")
    assert poam["metadata"]["title"].endswith("(includes SIMULATED data)")
    assert _props(poam["metadata"])["includes-simulated-data"] == "true"
    assert {_props(r)["provenance"] for r in poam["risks"]} == {"SIMULATED"}
    titles = set(_by_title(poam))
    assert any(t.startswith("CVE-2020-1472 on ") for t in titles)
    assert any(t.startswith("Default credentials on the management console on ") for t in titles)


def test_only_a_role_that_may_export_reports_gets_it_and_it_is_audited(
    db_app: FastAPI, db_client: TestClient, eng: dict[str, str], manager: dict[str, str],
    gvmd: FakeGmp,
) -> None:  # fmt: skip
    _synced(db_client, eng, gvmd)
    assert db_client.get(POAM, headers=eng).status_code == 403
    executive = _headers(db_app, "eve@example.com", Role.EXECUTIVE)
    assert db_client.get(POAM, headers=executive).status_code == 403
    auditor = _headers(db_app, "ari@example.com", Role.AUDITOR)
    poam = _export(db_client, auditor)
    assert db_client.get(f"{POAM}?closed_days=367", headers=auditor).status_code == 422

    (entry,) = [e for e in audit_entries(db_app) if e.action == AuditAction.REPORT_EXPORTED.value]
    assert entry.resource_id == "poam"
    assert entry.details["items"] == 4
    assert entry.details["document_uuid"] == poam["uuid"]


def test_a_rescan_that_reopens_a_finding_logs_it(
    db_client: TestClient, eng: dict[str, str], manager: dict[str, str], gvmd: FakeGmp
) -> None:
    task, integration = _synced(db_client, eng, gvmd)
    gvmd.rescan(task, [DC01], [])
    _sync(db_client, eng, integration)
    gvmd.rescan(
        task, [DC01], [result(DC01, [], port="3389/tcp", severity=4.3, name="Weak RDP encryption")]
    )
    _sync(db_client, eng, integration)
    found = _by_title(_export(db_client, manager))
    risk = found[next(k for k in found if k.startswith("Weak RDP encryption on "))]["risk"]
    assert risk["status"] == "open"
    assert [e["title"] for e in risk["risk-log"]["entries"]] == [
        "Opened",
        "Resolved: no longer reported",
        "Reopened",
    ]
