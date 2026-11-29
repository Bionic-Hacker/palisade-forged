"""The Wazuh API client (ADR-0009), against a stand-in Wazuh over real, pinned TLS."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

import pytest

from app.integrations import wazuh as wazuh_module
from app.integrations.probe import parse_target
from app.integrations.safe_http import SafeSession, Tls
from app.integrations.wazuh import (
    WazuhAuthError,
    WazuhClient,
    WazuhError,
    parse_agent,
    split_login,
)
from tests.fake_wazuh import FakeWazuh, agent, running_fake_wazuh

NET = {"timeout_seconds": 3.0, "allow_loopback": True}


@pytest.fixture
def wazuh() -> Iterator[FakeWazuh]:
    with running_fake_wazuh() as server:
        server.agents = [
            agent("000", "wazuh.manager", lastKeepAlive="9999-12-31T23:59:59+00:00"),
            agent("001", "dc01"),
            agent("002", "ws-07", "disconnected"),
        ]
        yield server


@pytest.fixture
def session(wazuh: FakeWazuh) -> Iterator[SafeSession]:
    target = parse_target(wazuh.url, allow_http=False, default_port=55000)
    with SafeSession(target, tls=Tls(verify=False, pin_sha256=wazuh.sha256), **NET) as s:
        yield s


def test_signs_in_and_reads_version_and_agent_counts(
    wazuh: FakeWazuh, session: SafeSession
) -> None:
    client = WazuhClient(session, wazuh.login)
    info = client.info()
    summary = client.agent_summary()
    assert (info.version, info.hostname) == ("4.14.11", "wazuh.manager")
    assert (summary.active, summary.disconnected, summary.total) == (2, 1, 3)
    # One sign-in, then the token: the password crossed the wire exactly once.
    assert [r["path"] for r in wazuh.requests] == [
        "/security/user/authenticate",
        "/",
        "/agents/summary/status",
    ]
    assert wazuh.authorizations()[0].startswith("Basic ")
    assert all(a.startswith("Bearer ") for a in wazuh.authorizations()[1:])


def test_reads_every_page_of_agents(
    wazuh: FakeWazuh, session: SafeSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wazuh_module, "PAGE_SIZE", 2)
    wazuh.agents += [agent(f"{n:03d}", f"host-{n}") for n in range(3, 8)]
    agents = WazuhClient(session, wazuh.login).agents()
    assert [a.agent_id for a in agents] == [f"{n:03d}" for n in range(8)]
    assert sum(1 for r in wazuh.requests if r["path"] == "/agents") == 4
    manager = agents[0]
    assert manager.last_seen_at is None  # Wazuh's "end of time" keep-alive for the manager
    assert agents[2].status == "disconnected"
    assert agents[1].last_seen_at == datetime(2026, 11, 27, 22, 0, tzinfo=UTC)


def test_a_refused_login_is_reported_as_such(wazuh: FakeWazuh, session: SafeSession) -> None:
    with pytest.raises(WazuhAuthError, match="refused the stored login"):
        WazuhClient(session, "palisade:wrong-password").info()


def test_a_missing_permission_names_the_endpoint(wazuh: FakeWazuh, session: SafeSession) -> None:
    wazuh.forbidden.add("/agents")
    with pytest.raises(WazuhError, match="'palisade' may not read /agents"):
        WazuhClient(session, wazuh.login).agents()


def test_an_implausible_inventory_is_refused(
    wazuh: FakeWazuh, session: SafeSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wazuh_module, "MAX_AGENTS", 2)
    with pytest.raises(WazuhError, match="more than 2 allowed"):
        WazuhClient(session, wazuh.login).agents()


def test_agent_records_are_parsed_defensively() -> None:
    assert parse_agent("not a dict") is None
    assert parse_agent({"id": "001"}) is None  # no name
    parsed = parse_agent(
        {
            "id": "009",
            "name": "x" * 400,
            "ip": "any",
            "registerIP": "10.9.9.9",
            "status": "ACTIVE",
            "os": "not a dict",
            "group": ["default", 42, {"bad": 1}, ""],
            "dateAdd": "garbage",
            "lastKeepAlive": "2026-11-27T22:00:00Z",
        }
    )
    assert parsed is not None
    assert len(parsed.name) == 255
    assert parsed.ip == "10.9.9.9"  # "any" means the agent registered from anywhere
    assert parsed.status == "active"
    assert parsed.os_name is None
    assert parsed.groups == ("default", "42")
    assert parsed.registered_at is None
    assert parsed.last_seen_at == datetime(2026, 11, 27, 22, 0, tzinfo=UTC)


@pytest.mark.parametrize("bad", ["no-colon", ":password", "user:", ""])
def test_a_login_is_username_colon_password(bad: str) -> None:
    with pytest.raises(ValueError, match="username:password"):
        split_login(bad)


def test_the_password_may_contain_colons() -> None:
    assert split_login("palisade:a:b:c") == ("palisade", "a:b:c")


def test_the_indexer_registered_as_the_server_api_is_named(
    wazuh: FakeWazuh, session: SafeSession
) -> None:
    wazuh.role = "indexer"
    with pytest.raises(WazuhError, match=r"not the Wazuh server API \(the Wazuh indexer"):
        WazuhClient(session, wazuh.login).info()
