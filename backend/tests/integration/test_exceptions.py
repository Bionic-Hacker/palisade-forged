"""Risk exceptions (ADR-0014): asked for, approved by someone else, in force, ended.

The rules under test: four eyes (the approver is never the requester, and only a role holding
exceptions:approve decides); the limits (no forensic-triage finding, 14 days for a CVE in KEV,
90 otherwise, 180 as the database's ceiling); the checks run again at approval; an exception never
changes the finding's deadline but keeps it from counting as overdue; once it expires or is
revoked the deadline applies again; and the database itself refuses edits, deletion, an
un-revocation and a self-approval.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.services.audit import AuditAction
from tests.fake_wazuh import FakeWazuh, agent, running_fake_wazuh, vuln
from tests.helpers import audit_entries, bearer, create_user, session_token

pytestmark = [pytest.mark.security, pytest.mark.db]

OPENSSH = "CVE-2024-6387"
OPENSSL = "CVE-2023-0286"
REASON = "Vendor appliance; the fixed build is not certified until the March release."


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
        server.agents = [agent("000", "wazuh.manager"), agent("001", "dc01.corp.example")]
        server.vulnerabilities = [
            vuln("001", OPENSSH, "openssh-server", "8.7p1", severity="High", score=8.1),
            vuln("001", OPENSSL, "openssl", "3.0.7", severity="High", score=7.4),
        ]
        yield server


@pytest.fixture
def findings(db_client: TestClient, eng: dict[str, str], wazuh: FakeWazuh) -> dict[str, str]:
    """CVE -> finding id, after a sync of the stand-in Wazuh."""
    created = db_client.post(
        "/api/v1/integrations",
        headers=eng,
        json={
            "connector": "wazuh_indexer",
            "name": "indexer",
            "mode": "LIVE",
            "base_url": wazuh.url,
            "credential": wazuh.login,
        },
    )
    integration = created.json()["id"]
    seen = db_client.post(f"/api/v1/integrations/{integration}/tls/inspect", headers=eng)
    db_client.put(
        f"/api/v1/integrations/{integration}/tls/pin",
        headers=eng,
        json={"sha256": seen.json()["sha256"]},
    )
    assert db_client.post(f"/api/v1/integrations/{integration}/sync", headers=eng).is_success
    page = db_client.get("/api/v1/vulnerabilities", headers=eng).json()
    return {v["cve"]: v["id"] for v in page["items"]}


def _ask(client: TestClient, headers: dict[str, str], finding: str, **body: Any):  # type: ignore[no-untyped-def]
    return client.post(
        f"/api/v1/vulnerabilities/{finding}/exceptions",
        headers=headers,
        json={"reason": REASON, "days": 30, **body},
    )


def _approve(client: TestClient, headers: dict[str, str], approval: str):  # type: ignore[no-untyped-def]
    return client.post(f"/api/v1/approvals/{approval}/approve", headers=headers, json={})


def _finding(client: TestClient, headers: dict[str, str], finding: str) -> dict[str, Any]:
    return dict(client.get(f"/api/v1/vulnerabilities/{finding}", headers=headers).json())


def _migrator_sql(engine: Engine, sql: str, **params: object) -> None:
    with engine.begin() as conn:
        conn.execute(text(sql), params)


def test_an_exception_is_asked_for_then_granted_by_someone_else(
    db_client: TestClient,
    db_app: FastAPI,
    eng: dict[str, str],
    manager: dict[str, str],
    findings: dict[str, str],
) -> None:
    finding = findings[OPENSSH]
    asked = _ask(db_client, eng, finding)
    assert asked.status_code == 202, asked.text
    approval = asked.json()
    assert approval["status"] == "PENDING"
    assert approval["target_type"] == "finding"
    assert approval["target_label"] == f"{OPENSSH} on dc01.corp.example"
    assert approval["payload"]["days"] == 30
    # Nothing changes until it is approved.
    assert _finding(db_client, eng, finding)["exception"] is None

    # The manager sees it on Approvals and approves it.
    pending = db_client.get("/api/v1/approvals?status=PENDING", headers=manager).json()
    assert [a["id"] for a in pending["items"]] == [approval["id"]]
    approved = _approve(db_client, manager, approval["id"])
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"

    detail = _finding(db_client, eng, finding)
    exception = detail["exception"]
    assert exception["status"] == "active"
    assert exception["days"] == 30
    assert exception["requested_by"] == "erin@example.com"
    assert exception["approved_by"] == "vince@example.com"
    assert exception["reason"] == REASON
    # The deadline itself never changes.
    before = db_client.get("/api/v1/vulnerabilities?status=all", headers=eng).json()
    assert {v["id"]: v["due_at"] for v in before["items"]}[finding] == detail["due_at"]

    listed = db_client.get("/api/v1/exceptions", headers=eng).json()
    assert [e["cve"] for e in listed["items"]] == [OPENSSH]
    assert listed["counts"]["active"] == 1

    entry = audit_entries(db_app, AuditAction.RISK_EXCEPTION_GRANTED)[-1]
    assert entry.details["cve"] == OPENSSH
    assert entry.details["host"] == "dc01.corp.example"
    assert entry.details["days"] == 30
    assert entry.details["requested_by"] == "erin@example.com"


def test_only_the_programmes_owner_approves_and_nobody_their_own(
    db_client: TestClient,
    db_app: FastAPI,
    eng: dict[str, str],
    manager: dict[str, str],
    findings: dict[str, str],
) -> None:
    approval = _ask(db_client, eng, findings[OPENSSH]).json()["id"]
    # Another engineer can ask but not approve; the requester cannot approve.
    other_engineer = _headers(db_app, "omar@example.com", Role.SECURITY_ENGINEER)
    assert _approve(db_client, other_engineer, approval).status_code == 404
    assert _approve(db_client, eng, approval).status_code in (403, 409)
    # The manager approves but may not ask (it would be approving their own risk).
    assert _ask(db_client, manager, findings[OPENSSL]).status_code == 403
    # Auditors and executives do neither.
    for role in (Role.AUDITOR, Role.EXECUTIVE):
        h = _headers(db_app, f"{role.value.lower()}@example.com", role)
        assert _ask(db_client, h, findings[OPENSSL]).status_code == 403


def test_the_limits(
    db_client: TestClient,
    eng: dict[str, str],
    findings: dict[str, str],
    migrator_engine: Engine,
) -> None:
    finding = findings[OPENSSH]
    too_long = _ask(db_client, eng, finding, days=91)
    assert too_long.status_code == 422
    assert too_long.json()["error"]["code"] == "exception_too_long"
    assert _ask(db_client, eng, finding, days=181).status_code == 422  # schema: never over 180
    assert _ask(db_client, eng, finding, reason="because").status_code == 422
    assert _ask(db_client, eng, finding, days=0).status_code == 422

    # A CVE CISA lists as exploited: 14 days at most.
    _migrator_sql(
        migrator_engine,
        "INSERT INTO palisade.cve_intel (cve, kev, kev_date_added, updated_at) "
        "VALUES (:c, true, '2024-07-01', now())",
        c=OPENSSH,
    )
    kev = _ask(db_client, eng, finding, days=30)
    assert kev.status_code == 422
    assert "for a CVE in CISA KEV" in kev.json()["error"]["message"]
    assert _ask(db_client, eng, finding, days=14).status_code == 202

    # Forensic triage is never excepted.
    _migrator_sql(
        migrator_engine,
        "UPDATE palisade.findings SET remediation_tier = '3d_triage', forensic_triage = true "
        "WHERE id = :f",
        f=findings[OPENSSL],
    )
    triage = _ask(db_client, eng, findings[OPENSSL], days=7)
    assert triage.status_code == 409
    assert triage.json()["error"]["code"] == "triage_not_exceptable"

    missing = _ask(db_client, eng, str(uuid.uuid4()))
    assert missing.status_code == 404


def test_one_at_a_time_and_no_renewal(
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    findings: dict[str, str],
) -> None:
    finding = findings[OPENSSH]
    approval = _ask(db_client, eng, finding).json()["id"]
    waiting = _ask(db_client, eng, finding)
    assert waiting.status_code == 409
    assert waiting.json()["error"]["code"] == "approval_pending"
    _approve(db_client, manager, approval)
    again = _ask(db_client, eng, finding)
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "exception_in_force"


def test_the_rules_are_checked_again_when_approved(
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    findings: dict[str, str],
    migrator_engine: Engine,
) -> None:
    approval = _ask(db_client, eng, findings[OPENSSH]).json()["id"]
    # Between the request and the decision, CISA adds the CVE to KEV: 30 days is now too long.
    _migrator_sql(
        migrator_engine,
        "INSERT INTO palisade.cve_intel (cve, kev, kev_date_added, updated_at) "
        "VALUES (:c, true, '2026-11-30', now())",
        c=OPENSSH,
    )
    failed = _approve(db_client, manager, approval)
    assert failed.status_code == 409
    assert "At most 14 days" in failed.json()["error"]["message"]
    assert _finding(db_client, eng, findings[OPENSSH])["exception"] is None
    closed = db_client.get(f"/api/v1/approvals/{approval}", headers=manager).json()
    assert closed["status"] == "FAILED"


def test_an_excepted_finding_is_not_overdue_until_the_exception_ends(
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    findings: dict[str, str],
    migrator_engine: Engine,
) -> None:
    finding = findings[OPENSSH]
    # The finding opened long ago: its deadline has passed.
    _migrator_sql(
        migrator_engine,
        "UPDATE palisade.findings SET due_at = now() - interval '2 days' WHERE id = :f",
        f=finding,
    )
    page = db_client.get("/api/v1/vulnerabilities?overdue=true", headers=eng).json()
    assert [v["id"] for v in page["items"]] == [finding]

    _approve(db_client, manager, _ask(db_client, eng, finding).json()["id"])
    page = db_client.get("/api/v1/vulnerabilities", headers=eng).json()
    assert (page["open"]["overdue"], page["open"]["excepted"]) == (0, 1)
    assert db_client.get("/api/v1/vulnerabilities?overdue=true", headers=eng).json()["items"] == []
    excepted = db_client.get("/api/v1/vulnerabilities?excepted=true", headers=eng).json()
    assert [v["id"] for v in excepted["items"]] == [finding]

    # The exception ends (moved into the past, as the table's owner): overdue again at once.
    with migrator_engine.begin() as conn:
        conn.execute(text("ALTER TABLE palisade.risk_exceptions DISABLE TRIGGER USER"))
        conn.execute(
            text(
                "UPDATE palisade.risk_exceptions SET granted_at = now() - interval '31 days', "
                "expires_at = now() - interval '1 day' WHERE finding_id = :f"
            ),
            {"f": finding},
        )
        conn.execute(text("ALTER TABLE palisade.risk_exceptions ENABLE TRIGGER USER"))
    page = db_client.get("/api/v1/vulnerabilities", headers=eng).json()
    assert (page["open"]["overdue"], page["open"]["excepted"]) == (1, 0)
    assert _finding(db_client, eng, finding)["exception"] is None
    expired = db_client.get("/api/v1/exceptions?status=expired", headers=eng).json()
    assert [e["status"] for e in expired["items"]] == ["expired"]
    # No renewal: a new exception is a new request.
    assert _ask(db_client, eng, finding).status_code == 202


def test_a_manager_revokes_an_exception_early(
    db_client: TestClient,
    db_app: FastAPI,
    eng: dict[str, str],
    manager: dict[str, str],
    findings: dict[str, str],
) -> None:
    finding = findings[OPENSSH]
    _approve(db_client, manager, _ask(db_client, eng, finding).json()["id"])
    exception = _finding(db_client, eng, finding)["exception"]["id"]

    refused = db_client.post(
        f"/api/v1/exceptions/{exception}/revoke", headers=eng, json={"reason": "no longer"}
    )
    assert refused.status_code == 403
    revoked = db_client.post(
        f"/api/v1/exceptions/{exception}/revoke",
        headers=manager,
        json={"reason": "the vendor shipped a certified build"},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked"
    assert revoked.json()["revoked_by"] == "vince@example.com"
    assert _finding(db_client, eng, finding)["exception"] is None
    twice = db_client.post(
        f"/api/v1/exceptions/{exception}/revoke", headers=manager, json={"reason": "again"}
    )
    assert twice.status_code == 409
    entry = audit_entries(db_app, AuditAction.RISK_EXCEPTION_REVOKED)[-1]
    assert entry.details["reason"] == "the vendor shipped a certified build"
    listed = db_client.get("/api/v1/exceptions?status=all", headers=eng).json()
    assert listed["counts"]["revoked"] == 1


def test_a_resolved_finding_needs_no_exception(
    db_client: TestClient,
    eng: dict[str, str],
    findings: dict[str, str],
    migrator_engine: Engine,
) -> None:
    _migrator_sql(
        migrator_engine,
        "UPDATE palisade.findings SET status = 'resolved', resolved_at = now() WHERE id = :f",
        f=findings[OPENSSH],
    )
    resolved = _ask(db_client, eng, findings[OPENSSH])
    assert resolved.status_code == 409
    assert resolved.json()["error"]["code"] == "finding_resolved"


def test_the_database_keeps_a_granted_exception_as_it_was(
    db_client: TestClient,
    eng: dict[str, str],
    manager: dict[str, str],
    findings: dict[str, str],
    migrator_engine: Engine,
) -> None:
    from app.core.config import DbRole
    from app.db.session import build_engine
    from tests.conftest import make_settings

    _approve(db_client, manager, _ask(db_client, eng, findings[OPENSSH]).json()["id"])
    app_engine = build_engine(make_settings(), DbRole.APP)
    bind = "SELECT set_config('palisade.tenant_id', :t, true)"
    try:
        # The app role may not change what was granted, nor delete it.
        for sql in (
            "UPDATE palisade.risk_exceptions SET days = 180",
            "UPDATE palisade.risk_exceptions SET reason = 'edited after the fact'",
            "DELETE FROM palisade.risk_exceptions",
        ):
            with app_engine.begin() as conn:
                conn.execute(text(bind), {"t": str(LAB_TENANT_ID)})
                with pytest.raises(DBAPIError, match="permission denied"):
                    conn.execute(text(sql))
    finally:
        app_engine.dispose()

    # Even the owner cannot: the trigger freezes it, and a revocation is one-way.
    with pytest.raises(DBAPIError, match="only a revocation"):
        _migrator_sql(migrator_engine, "UPDATE palisade.risk_exceptions SET days = 1")
    with pytest.raises(DBAPIError, match="permanent records"):
        _migrator_sql(migrator_engine, "DELETE FROM palisade.risk_exceptions")
    _migrator_sql(
        migrator_engine,
        "UPDATE palisade.risk_exceptions SET revoked_at = now(), revoked_by_id = gen_random_uuid(),"
        " revoked_by_label = 'x@example.com', revoke_reason = 'test'",
    )
    with pytest.raises(DBAPIError, match="already revoked"):
        _migrator_sql(
            migrator_engine,
            "UPDATE palisade.risk_exceptions SET revoked_at = NULL, revoked_by_id = NULL, "
            "revoked_by_label = NULL, revoke_reason = NULL",
        )
    # Four eyes, and the ceiling, are the database's own rules too.
    for bad in (
        "approved_by_id = requested_by_id",
        "days = 181",
        "expires_at = granted_at + interval '400 days'",
    ):
        with pytest.raises(DBAPIError, match="ck_risk_exceptions"):
            _insert_variant(migrator_engine, bad)


def _insert_variant(engine: Engine, change: str) -> None:
    """Insert a copy of the granted exception with one rule broken."""
    column, value = (part.strip() for part in change.split("=", 1))
    columns = [
        "tenant_id",
        "finding_id",
        "reason",
        "days",
        "granted_at",
        "expires_at",
        "requested_by_id",
        "requested_by_label",
        "approved_by_id",
        "approved_by_label",
    ]
    select_list = ", ".join(value if c == column else c for c in columns)
    _migrator_sql(
        engine,
        f"INSERT INTO palisade.risk_exceptions (id, approval_id, {', '.join(columns)}) "  # noqa: S608
        f"SELECT gen_random_uuid(), gen_random_uuid(), {select_list} "
        "FROM palisade.risk_exceptions LIMIT 1",
    )
