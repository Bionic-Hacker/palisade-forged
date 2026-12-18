"""The GMP client (ADR-0017): pinned TLS before any login, safe XML, complete or not.

Runs against tests/fake_gmp.py: a stand-in gvmd over real TLS with a self-signed certificate.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from defusedxml.ElementTree import fromstring

from app.integrations.gmp import (
    MIN_QOD,
    GmpAuthError,
    GmpClient,
    GmpConnection,
    GmpError,
    NetworkSnapshot,
    NetworkVulnerability,
    describe,
    parse_result,
    severity_for_score,
)
from app.integrations.probe import Target, UnsafeTargetError, parse_target
from app.integrations.safe_http import Tls, TransportError, UntrustedServerError
from tests.fake_gmp import FakeGmp, result, running_fake_gmp

pytestmark = pytest.mark.security

NET = {"timeout_seconds": 3.0, "allow_loopback": True}
LOG4SHELL = "CVE-2021-44228"


@pytest.fixture
def gvmd() -> Iterator[FakeGmp]:
    with running_fake_gmp() as server:
        yield server


def _target(server: FakeGmp) -> Target:
    return parse_target(server.url, allow_http=False, default_port=9390)


def _client(server: FakeGmp, **net: object) -> tuple[GmpConnection, GmpClient]:
    conn = GmpConnection(
        _target(server), tls=Tls(verify=False, pin_sha256=server.sha256), **{**NET, **net}
    )
    return conn, GmpClient(conn, server.login())


# --- trust before the login -----------------------------------------------------------------


def test_a_pinned_certificate_is_trusted_and_the_observer_signs_in(gvmd: FakeGmp) -> None:
    conn, client = _client(gvmd)
    with conn:
        assert client.version() == "22.7"
        client.sign_in()
    assert gvmd.commands == ["get_version", "authenticate"]


def test_a_different_certificate_is_refused_before_anything_is_sent(gvmd: FakeGmp) -> None:
    with pytest.raises(TransportError, match="does not match the pinned one"):
        GmpConnection(_target(gvmd), tls=Tls(verify=False, pin_sha256="0" * 64), **NET)
    assert gvmd.received == []  # not one byte, and no password


def test_an_unverified_unpinned_server_is_never_trusted_with_a_login(gvmd: FakeGmp) -> None:
    with pytest.raises(UntrustedServerError):
        GmpConnection(_target(gvmd), tls=Tls(verify=False), **NET)
    assert gvmd.received == []


def test_an_unpinned_connection_answers_get_version_but_never_carries_the_login(
    gvmd: FakeGmp,
) -> None:
    conn = GmpConnection(_target(gvmd), tls=Tls(verify=False), require_trust=False, **NET)
    client = GmpClient(conn, gvmd.login())
    with conn:
        assert client.version() == "22.7"  # reachable: no credential involved
        with pytest.raises(UntrustedServerError, match="pin it first"):
            client.sign_in()
    assert not gvmd.sent_password()
    assert gvmd.commands == ["get_version"]


def test_ca_verification_rejects_a_self_signed_server(gvmd: FakeGmp) -> None:
    with pytest.raises(TransportError, match="TLS verification failed"):
        GmpConnection(_target(gvmd), tls=Tls(verify=True), **NET)
    assert not gvmd.sent_password()


def test_plain_addresses_never_carry_a_login() -> None:
    target = parse_target("http://localhost:9390", allow_http=True, default_port=9390)
    for require_trust in (True, False):
        with pytest.raises(UntrustedServerError, match="only ever sent over https"):
            GmpConnection(
                target,
                tls=Tls(verify=False, pin_sha256="0" * 64),
                require_trust=require_trust,
                **NET,
            )


def test_the_address_is_vetted_before_connecting(gvmd: FakeGmp) -> None:
    with pytest.raises(UnsafeTargetError):
        GmpConnection(
            _target(gvmd),
            tls=Tls(verify=False, pin_sha256=gvmd.sha256),
            timeout_seconds=3.0,
            allow_loopback=False,  # a deployed environment: loopback is not a tool
        )
    assert gvmd.received == []


def test_a_wrong_login_is_reported_as_such(gvmd: FakeGmp) -> None:
    conn = GmpConnection(_target(gvmd), tls=Tls(verify=False, pin_sha256=gvmd.sha256), **NET)
    with conn, pytest.raises(GmpAuthError, match="refused the login"):
        GmpClient(conn, "palisade:wrong").sign_in()


def test_a_refused_command_is_a_safe_message(gvmd: FakeGmp) -> None:
    gvmd.refuse = "get_tasks"
    conn, client = _client(gvmd)
    with conn, pytest.raises(GmpError, match=r"refused get_tasks \(403: Permission denied\)"):
        client.tasks()


# --- the XML is untrusted ------------------------------------------------------------------


def test_a_dtd_is_refused_so_entities_never_expand(gvmd: FakeGmp) -> None:
    gvmd.garbage = (
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">'
        b'<!ENTITY b "&a;&a;&a;&a;&a;">]><get_version_response status="200">'
        b"<version>&b;</version></get_version_response>"
    )
    conn, client = _client(gvmd)
    with conn, pytest.raises(GmpError, match="not safe, well-formed XML"):
        client.version()


def test_an_external_entity_is_refused(gvmd: FakeGmp) -> None:
    gvmd.garbage = (
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        b'<get_version_response status="200"><version>&e;</version></get_version_response>'
    )
    conn, client = _client(gvmd)
    with conn, pytest.raises(GmpError, match="not safe, well-formed XML"):
        client.version()


def test_responses_are_size_capped(gvmd: FakeGmp) -> None:
    gvmd.garbage = b'<get_version_response status="200"><version>' + b"9" * 5000
    conn, client = _client(gvmd, max_bytes=1024)
    with conn, pytest.raises(TransportError, match="too large"):
        client.version()


def test_a_response_that_never_finishes_times_out(gvmd: FakeGmp) -> None:
    gvmd.garbage = b'<get_version_response status="200"><version>22.7'
    conn, client = _client(gvmd, timeout_seconds=1.0)
    with conn, pytest.raises(TransportError, match="timed out"):
        client.version()


def test_an_answer_to_a_different_command_is_refused(gvmd: FakeGmp) -> None:
    gvmd.garbage = b'<get_tasks_response status="200"/>'
    conn, client = _client(gvmd)
    with conn, pytest.raises(GmpError, match="answered get_version with something else"):
        client.version()


# --- reading what was scanned ----------------------------------------------------------------


def test_a_snapshot_reads_every_finished_report_completely(gvmd: FakeGmp) -> None:
    gvmd.add_task(
        "lab hosts",
        ["10.0.0.5", "10.0.0.6"],
        [
            result("10.0.0.5", [LOG4SHELL], port="8080/tcp", severity=10.0, hostname="lab-01"),
            result("10.0.0.6", ["CVE-2023-44487", "CVE-2023-45802"], severity=7.5),
            result("10.0.0.6", [], port="22/tcp", severity=5.0, name="Weak SSH ciphers"),
            result("10.0.0.6", ["CVE-2020-0001"], qod=30),  # below the QoD floor: not sent
        ],
    )
    conn, client = _client(gvmd)
    with conn:
        snap = client.snapshot(limit=1000)
    assert snap.complete
    assert snap.reason is None
    assert (snap.tasks, snap.reports, snap.results, snap.without_cve) == (1, 1, 3, 1)
    assert snap.scanned_hosts == {"10.0.0.5", "10.0.0.6"}
    by_cve = {f.cve: f for f in snap.findings if f.cve}
    assert sorted(by_cve) == [LOG4SHELL, "CVE-2023-44487", "CVE-2023-45802"]
    # The result without a CVE is one finding of its own, per host, port and test (ADR-0020).
    (weak,) = [f for f in snap.findings if f.cve is None]
    assert (weak.host_ip, weak.port_label, weak.nvt_name) == (
        "10.0.0.6",
        "22/tcp",
        "Weak SSH ciphers",
    )
    assert (weak.severity, weak.score) == ("medium", 5.0)
    assert weak.finding_id == f"10.0.0.6|22/tcp|{weak.nvt_oid}"
    assert len(snap.findings) == 4
    log4 = by_cve[LOG4SHELL]
    assert (log4.host_ip, log4.host_name, log4.port, log4.protocol) == (
        "10.0.0.5",
        "lab-01",
        8080,
        "tcp",
    )
    assert (log4.severity, log4.score, log4.qod, log4.solution_type) == (
        "critical",
        10.0,
        80,
        "VendorFix",
    )
    assert log4.finding_id.startswith("10.0.0.5|8080/tcp|1.3.6.1.4.1.25623.")
    assert log4.finding_id.endswith(f"|{LOG4SHELL}")
    # One result naming two CVEs is two findings, each with its own deadline later.
    assert by_cve["CVE-2023-44487"].nvt_oid == by_cve["CVE-2023-45802"].nvt_oid
    assert f"min_qod={MIN_QOD}" in b"".join(gvmd.received).decode()
    assert describe(snap).endswith("1 without a CVE")
    assert not gvmd.sent_password() or gvmd.commands[0] == "authenticate"


def test_a_host_scanned_clean_still_counts_as_scanned(gvmd: FakeGmp) -> None:
    # gvmd lists only hosts with a matching result unless asked for result_hosts_only=0; without
    # it a host scanned clean would vanish from the report and its fixed findings never resolve.
    gvmd.add_task(
        "clean rescan",
        ["10.0.0.5", "10.0.0.6"],
        [
            result("10.0.0.5", [LOG4SHELL]),
            result("10.0.0.6", ["CVE-2020-0002"], severity=0.0),  # a log entry: filtered out
        ],
    )
    conn, client = _client(gvmd)
    with conn:
        snap = client.snapshot(limit=1000)
    assert snap.complete
    assert snap.scanned_hosts == {"10.0.0.5", "10.0.0.6"}
    assert "result_hosts_only=0" in b"".join(gvmd.received).decode()


def test_a_report_that_is_still_running_is_not_complete(gvmd: FakeGmp) -> None:
    gvmd.add_task("busy", ["10.0.0.5"], [result("10.0.0.5", [LOG4SHELL])], status="Running")
    conn, client = _client(gvmd)
    with conn:
        snap = client.snapshot(limit=1000)
    assert not snap.complete
    assert "its last report is running" in (snap.reason or "")


def test_a_cut_short_report_is_not_complete(gvmd: FakeGmp) -> None:
    gvmd.add_task("cut", ["10.0.0.5"], [result("10.0.0.5", [LOG4SHELL])], short_by=2)
    conn, client = _client(gvmd)
    with conn:
        snap = client.snapshot(limit=1000)
    assert not snap.complete
    assert "1 of 3 results arrived" in (snap.reason or "")


def test_the_limit_makes_a_read_incomplete_rather_than_silently_short(gvmd: FakeGmp) -> None:
    gvmd.add_task(
        "many", ["10.0.0.5"], [result("10.0.0.5", [f"CVE-2024-{1000 + i}"]) for i in range(5)]
    )
    conn, client = _client(gvmd)
    with conn:
        snap = client.snapshot(limit=3)
    assert not snap.complete
    assert len(snap.findings) == 3
    assert "more than 3 findings" in (snap.reason or "")


def test_two_tasks_that_report_the_same_problem_make_one_finding(gvmd: FakeGmp) -> None:
    same = result("10.0.0.5", [LOG4SHELL], port="8080/tcp", oid="1.3.6.1.4.1.25623.1.0.117843")
    gvmd.add_task("weekly", ["10.0.0.5"], [same])
    gvmd.add_task("ad hoc", ["10.0.0.5"], [same])
    conn, client = _client(gvmd)
    with conn:
        snap = client.snapshot(limit=1000)
    assert snap.complete
    assert len(snap.findings) == 1


def test_a_task_without_a_finished_report_adds_nothing(gvmd: FakeGmp) -> None:
    task = gvmd.add_task("new", ["10.0.0.5"], [])
    task.report = None
    conn, client = _client(gvmd)
    with conn:
        snap = client.snapshot(limit=1000)
    assert (snap.tasks, snap.reports, snap.complete) == (1, 0, True)


# --- parsing single results -----------------------------------------------------------------


def _result(xml: str) -> list[NetworkVulnerability]:
    return list(parse_result(fromstring(xml), "t", "r"))


NVT = '<nvt oid="1.3.6.1.4.1.25623.1.0.100001"><name>Test</name><refs>{refs}</refs></nvt>'


def test_only_well_formed_cves_are_taken() -> None:
    refs = (
        '<ref type="cve" id="CVE-2021-44228"/><ref type="cve" id="cve-2014-0160"/>'
        '<ref type="cve" id="CVE-1-2"/><ref type="cve" id="CVE-2021-44228"/>'
        '<ref type="cert-bund" id="CB-K21/1270"/>'
    )
    items = _result(
        f"<result><host>10.0.0.5</host><port>443/tcp</port>{NVT.format(refs=refs)}"
        "<severity>10.0</severity></result>"
    )
    assert sorted(i.cve for i in items) == ["CVE-2014-0160", "CVE-2021-44228"]


@pytest.mark.parametrize(
    "host",
    ["", "not-an-ip", "10.0.0.256", "<b>x</b>"],
)
def test_a_result_without_a_usable_host_address_is_skipped(host: str) -> None:
    refs = '<ref type="cve" id="CVE-2021-44228"/>'
    assert _result(f"<result><host>{host}</host>{NVT.format(refs=refs)}</result>") == []


def test_a_malformed_test_identifier_is_skipped() -> None:
    xml = (
        '<result><host>10.0.0.5</host><nvt oid="1.3.6.1.4.1.25623.1.0.1;DROP">'
        '<refs><ref type="cve" id="CVE-2021-44228"/></refs></nvt></result>'
    )
    assert _result(xml) == []


def test_host_level_results_have_no_port() -> None:
    refs = '<ref type="cve" id="CVE-2021-44228"/>'
    (item,) = _result(
        f"<result><host>10.0.0.5</host><port>general/tcp</port>{NVT.format(refs=refs)}</result>"
    )
    assert (item.port, item.protocol, item.port_label) == (None, None, "general/tcp")


def test_the_fix_is_read_from_tags_when_there_is_no_solution_element() -> None:
    xml = (
        '<result><host>10.0.0.5</host><nvt oid="1.3.6.1.4.1.25623.1.0.100001">'
        "<name>Test</name><tags>summary=x|solution=Upgrade to 2.17.1|solution_type=VendorFix"
        '</tags><refs><ref type="cve" id="CVE-2021-44228"/></refs></nvt></result>'
    )
    (item,) = _result(xml)
    assert (item.solution, item.solution_type) == ("Upgrade to 2.17.1", "VendorFix")


@pytest.mark.parametrize(
    ("score", "severity"),
    [(None, None), (0.0, None), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"),
     (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10.0, "critical")],
)  # fmt: skip
def test_scores_map_to_cvss_bands(score: float | None, severity: str | None) -> None:
    assert severity_for_score(score) == severity


def test_an_incomplete_snapshot_keeps_its_first_reason() -> None:
    snap = NetworkSnapshot()
    snap.incomplete("first")
    snap.incomplete("second")
    assert (snap.complete, snap.reason) == (False, "first")
