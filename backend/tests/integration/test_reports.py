"""The vulnerability management report (ADR-0015).

Five LIVE findings, one per outcome, placed in time by the schema owner, plus simulated findings
that must never be counted:

    MET       due 10 days ago, fixed 12 days ago
    LATE      due 5 days ago, fixed 2 days ago          -> missed
    OPEN      due 3 days ago, still open, in KEV        -> missed, overdue in KEV
    EXCEPTED  due in 2 days, an exception in force      -> excepted
    PENDING   due in 5 days, open                       -> pending
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.services.audit import AuditAction
from app.services.reports import safe_cell
from tests.fake_wazuh import FakeWazuh, agent, running_fake_wazuh, vuln
from tests.helpers import audit_entries, bearer, create_user, session_token

pytestmark = [pytest.mark.security, pytest.mark.db]

MET, LATE, OPEN, EXCEPTED, PENDING = (
    "CVE-2024-0001",
    "CVE-2024-0002",
    "CVE-2024-0003",
    "CVE-2024-0004",
    "CVE-2024-0005",
)


def _headers(app: FastAPI, email: str, role: Role) -> dict[str, str]:
    user = create_user(
        app, email, role=role, tenant_id=LAB_TENANT_ID, mfa_enabled=True, mfa_secret=b"x"
    )
    return bearer(session_token(app, user))


@pytest.fixture
def eng(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "erin@example.com", Role.SECURITY_ENGINEER)


@pytest.fixture
def manager(db_app: FastAPI) -> dict[str, str]:
    return _headers(db_app, "vince@example.com", Role.VULNERABILITY_MANAGER)


@pytest.fixture
def wazuh() -> Iterator[FakeWazuh]:
    with running_fake_wazuh() as server:
        server.agents = [
            agent("000", "wazuh.manager"),
            agent("001", "web01.corp.example"),
            agent("002", "db01.corp.example"),
        ]
        server.vulnerabilities = [
            vuln("001", MET, "pkg-met", "1.0", agent_name="web01.corp.example"),
            vuln("001", LATE, "pkg-late", "1.0", agent_name="web01.corp.example"),
            vuln("002", OPEN, "pkg-open", "1.0", agent_name="db01.corp.example"),
            vuln("002", EXCEPTED, "pkg-excepted", "1.0", agent_name="db01.corp.example"),
            vuln("002", PENDING, "pkg-pending", "1.0", agent_name="db01.corp.example"),
        ]
        yield server


def _register(client: TestClient, headers: dict[str, str], server: FakeWazuh, mode: str) -> str:
    created = client.post(
        "/api/v1/integrations",
        headers=headers,
        json={
            "connector": "wazuh_indexer",
            "name": f"indexer {mode}",
            "mode": mode,
            "base_url": server.url,
            "credential": server.login,
        },
    ).json()
    integration = created["id"]
    if mode == "LIVE":
        seen = client.post(f"/api/v1/integrations/{integration}/tls/inspect", headers=headers)
        client.put(
            f"/api/v1/integrations/{integration}/tls/pin",
            headers=headers,
            json={"sha256": seen.json()["sha256"]},
        )
    assert client.post(f"/api/v1/integrations/{integration}/sync", headers=headers).is_success
    return str(integration)


@pytest.fixture
def placed(
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    wazuh: FakeWazuh,
    migrator_engine: Engine,
) -> dict[str, str]:
    """The five findings, placed in time; simulated findings alongside. CVE -> finding id."""
    _register(db_client, eng, wazuh, "LIVE")
    _register(db_client, eng, wazuh, "SIMULATED")  # never counted
    page = db_client.get("/api/v1/vulnerabilities?provenance=LIVE", headers=eng).json()
    ids = {v["cve"]: v["id"] for v in page["items"]}
    # The exception, through the real flow, before the finding is moved into the past.
    asked = db_client.post(
        f"/api/v1/vulnerabilities/{ids[EXCEPTED]}/exceptions",
        headers=eng,
        json={"reason": "Appliance; the certified build ships next month.", "days": 30},
    )
    assert db_client.post(
        f"/api/v1/approvals/{asked.json()['id']}/approve", headers=manager, json={}
    ).is_success
    plan = {
        # cve: (opened days ago, due in days (negative: past), fixed days ago or None)
        MET: (20, -10, 12),
        LATE: (20, -5, 2),
        OPEN: (20, -3, None),
        EXCEPTED: (20, 2, None),
        PENDING: (20, 5, None),
    }
    with migrator_engine.begin() as conn:
        for cve, (opened, due, fixed) in plan.items():
            conn.execute(
                text(
                    "UPDATE palisade.findings SET opened_at = now() - make_interval(days => :o), "
                    "due_at = now() + make_interval(days => :d), remediation_tier = '14d', "
                    "status = :s, resolved_at = CASE WHEN CAST(:f AS integer) IS NULL THEN NULL "
                    "ELSE now() - make_interval(days => CAST(:f AS integer)) END WHERE id = :i"
                ),
                {
                    "o": opened,
                    "d": due,
                    "f": fixed,
                    "s": "resolved" if fixed is not None else "open",
                    "i": ids[cve],
                },
            )
        conn.execute(
            text(
                "INSERT INTO palisade.cve_intel (cve, kev, kev_date_added, updated_at) "
                "VALUES (:c, true, '2024-07-01', now())"
            ),
            {"c": OPEN},
        )
    return ids


def _period() -> str:
    today = datetime.now(UTC).date()
    return f"from={today - timedelta(days=30)}&to={today + timedelta(days=10)}"


def test_deadlines_met_missed_and_excepted(
    db_client: TestClient, eng: dict[str, str], placed: dict[str, str]
) -> None:
    report = db_client.get(f"/api/v1/reports/vulnerabilities?{_period()}", headers=eng)
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["outcomes"] == {
        "due": 5,
        "met": 1,
        "missed": 2,
        "excepted": 1,
        "pending": 1,
        "on_time_rate": pytest.approx(1 / 3, abs=1e-4),
    }
    tier = next(t for t in body["by_tier"] if t["tier"] == "14d")
    assert tier["outcomes"]["met"] == 1
    assert tier["remediated"] == 2
    # Fixed 8 and 18 days after opening.
    assert tier["mean_days_to_remediate"] == pytest.approx(13.0, abs=0.1)
    assert tier["median_days_to_remediate"] == pytest.approx(13.0, abs=0.1)
    assert body["remediated"] == 2
    assert body["backlog"]["open"] == 3
    assert body["backlog"]["overdue"] == 1
    assert body["backlog"]["excepted"] == 1
    assert body["backlog"]["overdue_in_kev"] == 1
    assert body["exceptions"]["granted"] == 1
    assert body["exceptions"]["in_force_now"] == 1
    assert sum(w["remediated"] for w in body["weeks"]) == 2
    assert len(body["weeks"]) == 6  # 40 days
    hosts = {h["host"]: h for h in body["hosts"]}
    assert hosts["db01.corp.example"] == {
        "host": "db01.corp.example",
        "open": 3,
        "overdue": 1,
        "in_kev": 1,
    }
    assert body["hosts"][0]["host"] == "db01.corp.example"  # the most overdue first
    assert "LIVE and IMPORTED findings only" in body["basis"]


def test_simulated_findings_are_never_counted(
    db_client: TestClient, eng: dict[str, str], placed: dict[str, str]
) -> None:
    every = db_client.get("/api/v1/vulnerabilities?status=all", headers=eng).json()
    assert any(v["provenance"] == "SIMULATED" for v in every["items"])
    body = db_client.get(f"/api/v1/reports/vulnerabilities?{_period()}", headers=eng).json()
    assert body["backlog"]["open"] == 3  # the LIVE ones only


def test_an_executive_sees_the_numbers_without_host_names(
    db_client: TestClient, db_app: FastAPI, placed: dict[str, str]
) -> None:
    executive = _headers(db_app, "cxo@example.com", Role.EXECUTIVE)
    body = db_client.get(f"/api/v1/reports/vulnerabilities?{_period()}", headers=executive)
    assert body.status_code == 200
    assert body.json()["hosts"] is None
    assert body.json()["outcomes"]["missed"] == 2
    refused = db_client.get(
        f"/api/v1/reports/vulnerabilities/export?{_period()}", headers=executive
    )
    assert refused.status_code == 403


def test_the_export_is_the_evidence_and_is_audited(
    db_client: TestClient,
    db_app: FastAPI,
    eng: dict[str, str],
    manager: dict[str, str],
    placed: dict[str, str],
) -> None:
    assert (
        db_client.get(
            f"/api/v1/reports/vulnerabilities/export?{_period()}", headers=eng
        ).status_code
        == 403
    )
    exported = db_client.get(f"/api/v1/reports/vulnerabilities/export?{_period()}", headers=manager)
    assert exported.status_code == 200, exported.text
    assert exported.headers["content-type"].startswith("text/csv")
    assert "attachment; filename=" in exported.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(exported.text)))
    by_cve = {r["cve"]: r for r in rows}
    assert set(by_cve) == {MET, LATE, OPEN, EXCEPTED, PENDING}
    assert by_cve[MET]["outcome"] == "met"
    assert by_cve[LATE]["outcome"] == "missed"
    assert by_cve[OPEN]["outcome"] == "missed"
    assert by_cve[OPEN]["in_kev"] == "yes"
    assert by_cve[EXCEPTED]["outcome"] == "excepted"
    assert by_cve[EXCEPTED]["exception_approved_by"] == "vince@example.com"
    assert by_cve[PENDING]["outcome"] == "pending"
    entry = audit_entries(db_app, AuditAction.REPORT_EXPORTED)[-1]
    assert entry.details["rows"] == 5


def test_a_tool_supplied_value_cannot_become_a_spreadsheet_formula(
    db_client: TestClient,
    manager: dict[str, str],
    placed: dict[str, str],
    migrator_engine: Engine,
) -> None:
    with migrator_engine.begin() as conn:
        conn.execute(
            text("UPDATE palisade.findings SET host_name = :h WHERE id = :i"),
            {"h": '=HYPERLINK("http://evil.example","x")', "i": placed[OPEN]},
        )
    exported = db_client.get(f"/api/v1/reports/vulnerabilities/export?{_period()}", headers=manager)
    rows = {r["cve"]: r for r in csv.DictReader(io.StringIO(exported.text))}
    assert rows[OPEN]["host"].startswith("'=HYPERLINK")


@pytest.mark.parametrize(
    ("value", "safe"),
    [
        ("=1+1", "'=1+1"),
        ("+1", "'+1"),
        ("-1", "'-1"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tx", "'\tx"),
        ("openssl", "openssl"),
        ("", ""),
    ],
)
def test_safe_cell(value: str, safe: str) -> None:
    assert safe_cell(value) == safe


@pytest.mark.parametrize(
    "query",
    [
        "from=2026-11-30&to=2026-11-30",
        "from=2026-12-01&to=2026-11-01",
        "from=2024-01-01&to=2026-01-01",
    ],
)
def test_a_period_must_be_sensible(db_client: TestClient, eng: dict[str, str], query: str) -> None:
    assert db_client.get(f"/api/v1/reports/vulnerabilities?{query}", headers=eng).status_code == 422


def test_the_default_period_is_this_month(db_client: TestClient, eng: dict[str, str]) -> None:
    body = db_client.get("/api/v1/reports/vulnerabilities", headers=eng).json()
    today = datetime.now(UTC).date()
    assert body["period_from"] == today.replace(day=1).isoformat()
    assert body["period_to"] == (today + timedelta(days=1)).isoformat()
