"""Shipping the audit log to a SIEM (ADR-0011): complete, checked, and loud when tampered with."""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from app.core.config import DbRole
from app.db.session import build_engine, build_session_factory
from app.models.user import Role
from app.services.audit_export import FILE_NAME, AuditExporter
from app.worker import export_audit
from tests.conftest import make_settings
from tests.helpers import create_tenant, create_user

pytestmark = [pytest.mark.security, pytest.mark.db]


def _lines(directory: Path) -> list[dict[str, Any]]:
    path = directory / FILE_NAME
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def _export(directory: Path, *, verify: bool = False, **exporter: Any):  # type: ignore[no-untyped-def]
    engine = build_engine(make_settings(), DbRole.APP)
    try:
        return export_audit(
            engine,
            build_session_factory(engine),
            AuditExporter(directory, **exporter),
            verify=verify,
        )
    finally:
        engine.dispose()


def _fail_sign_ins(client: TestClient, email: str, times: int) -> None:
    for _ in range(times):
        client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password-x"})


def _tamper(migrator_engine: Engine) -> None:
    with migrator_engine.begin() as conn:
        conn.execute(
            text("ALTER TABLE palisade.audit_log DISABLE TRIGGER audit_log_no_update_delete")
        )
        conn.execute(
            text(
                "UPDATE palisade.audit_log SET actor_label = 'forged' "
                "WHERE seq = (SELECT max(seq) FROM palisade.audit_log WHERE action = 'auth.login')"
            )
        )
        conn.execute(
            text("ALTER TABLE palisade.audit_log ENABLE TRIGGER audit_log_no_update_delete")
        )


def test_every_tenants_records_are_exported_once_in_chain_order(
    db_app: FastAPI, db_client: TestClient, migrator_engine: Engine, tmp_path: Path
) -> None:
    create_user(db_app, "ana@example.com", role=Role.SECURITY_ANALYST)
    other = create_tenant(migrator_engine, "other-co")
    create_user(db_app, "olga@other.example", role=Role.SECURITY_ANALYST, tenant_id=other)
    _fail_sign_ins(db_client, "ana@example.com", 2)
    _fail_sign_ins(db_client, "olga@other.example", 1)  # recorded in other-co's own chain

    first = _export(tmp_path)
    lines = _lines(tmp_path)
    assert first.written == len(lines) > 0
    by_tenant: dict[str, list[dict[str, Any]]] = {}
    for line in lines:
        by_tenant.setdefault(line["palisade"]["tenant"], []).append(line["palisade"])
    assert {"lab", "other-co"} <= set(by_tenant)
    for events in by_tenant.values():
        # Chain order, and each record names its predecessor's hash.
        assert [e["seq"] for e in events] == sorted(e["seq"] for e in events)
        for before, after in itertools.pairwise(events):
            assert after["prev_hash"] == before["record_hash"]

    failures = [
        e for e in by_tenant["lab"] if e["action"] == "auth.login" and e["result"] == "failure"
    ]
    assert len(failures) == 2
    assert failures[0]["actor"] == "ana@example.com"
    assert failures[0]["details"] == {"reason": "bad_password"}  # why, never what was typed
    assert "wrong-password-x" not in (tmp_path / FILE_NAME).read_text()
    raw = [line for line in lines if line["palisade"]["action"] == "auth.login"]
    assert raw[0]["srcip"] == raw[0]["palisade"]["source_ip"]  # Wazuh groups by srcip

    assert _export(tmp_path).written == 0  # nothing new: nothing written
    _fail_sign_ins(db_client, "ana@example.com", 1)
    assert _export(tmp_path).written == 1
    assert len(_lines(tmp_path)) == len(lines) + 1


def test_a_tampered_record_is_not_exported_and_raises_the_alarm_once(
    db_app: FastAPI, db_client: TestClient, migrator_engine: Engine, tmp_path: Path
) -> None:
    create_user(db_app, "ana@example.com", role=Role.SECURITY_ANALYST)
    _export(tmp_path)  # everything so far
    _fail_sign_ins(db_client, "ana@example.com", 1)
    _tamper(migrator_engine)
    _fail_sign_ins(db_client, "ana@example.com", 1)

    run = _export(tmp_path)
    assert run.broken_tenants == 1
    last = _lines(tmp_path)[-1]["palisade"]
    assert last["event"] == "audit_chain_broken"
    assert (last["tenant"], last["reason"], last["found_by"]) == (
        "lab",
        "content does not match hash",
        "export",
    )
    exported = [line["palisade"].get("actor") for line in _lines(tmp_path)]
    assert "forged" not in exported  # the tampered record never reached the SIEM

    count = len(_lines(tmp_path))
    _export(tmp_path)
    assert len(_lines(tmp_path)) == count  # once, not on every run: the export stays stopped


def test_an_edit_to_an_already_exported_record_is_caught_by_verification(
    db_app: FastAPI, db_client: TestClient, migrator_engine: Engine, tmp_path: Path
) -> None:
    create_user(db_app, "ana@example.com", role=Role.SECURITY_ANALYST)
    _fail_sign_ins(db_client, "ana@example.com", 1)
    _export(tmp_path)  # the record is exported before it is changed
    _tamper(migrator_engine)
    assert _export(tmp_path).broken_tenants == 0  # the export only looks at new records
    run = _export(tmp_path, verify=True)
    assert run.verified
    alarms = [line["palisade"] for line in _lines(tmp_path) if line["palisade"]["event"] != "audit"]
    assert [(a["tenant"], a["found_by"]) for a in alarms] == [("lab", "verification")]
    _export(tmp_path, verify=True)
    alarms_again = [line for line in _lines(tmp_path) if line["palisade"]["event"] != "audit"]
    assert len(alarms_again) == 1  # the same break is reported once


def test_the_file_rotates_and_keeps_a_few_old_ones(
    db_app: FastAPI, db_client: TestClient, tmp_path: Path
) -> None:
    create_user(db_app, "ana@example.com", role=Role.SECURITY_ANALYST)
    for _ in range(5):
        _fail_sign_ins(db_client, "ana@example.com", 1)
        _export(tmp_path, max_bytes=200, keep=2)
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == [FILE_NAME, f"{FILE_NAME}.1", f"{FILE_NAME}.2"]
    assert oct((tmp_path / FILE_NAME).stat().st_mode & 0o777) == "0o640"


def test_the_app_role_cannot_rewind_the_export(db_app: FastAPI, tmp_path: Path) -> None:
    create_user(db_app, "ana@example.com", role=Role.SECURITY_ANALYST)
    _export(tmp_path)
    engine = build_engine(make_settings(), DbRole.APP)
    try:
        with engine.begin() as conn, pytest.raises(Exception, match="permission denied"):
            conn.execute(text("DELETE FROM palisade.audit_exports"))
    finally:
        engine.dispose()


def test_the_worker_exports_when_a_directory_is_configured(
    db_app: FastAPI, db_client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import worker

    create_user(db_app, "ana@example.com", role=Role.SECURITY_ANALYST)
    _fail_sign_ins(db_client, "ana@example.com", 1)
    monkeypatch.setattr(worker, "HEARTBEAT", tmp_path / "beat")
    monkeypatch.setattr(worker, "configure_logging", lambda level: None)

    monkeypatch.setattr(worker, "get_settings", make_settings)  # no directory: no export
    assert worker.main(["--once"]) == 0
    assert not (tmp_path / "export").exists()

    monkeypatch.setattr(
        worker, "get_settings", lambda: make_settings(audit_export_dir=tmp_path / "export")
    )
    assert worker.main(["--once"]) == 0
    actions = [line["palisade"]["action"] for line in _lines(tmp_path / "export")]
    assert "auth.login" in actions
    assert (tmp_path / "beat").exists()
