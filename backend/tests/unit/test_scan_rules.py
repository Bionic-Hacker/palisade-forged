"""The rules of a scan scope (ADR-0023): networks, limits and hours."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

import pytest

from app.core.scans import Hours, ScopeError, check_scope, check_targets

WEEKDAYS = 0b0011111


def test_networks_are_collapsed_and_counted() -> None:
    nets, excl = check_scope(
        ["10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24"], ["10.0.0.1/32"], allow_public=False
    )
    assert [str(n) for n in nets] == ["10.0.0.0/23"]
    assert [str(e) for e in excl] == ["10.0.0.1/32"]


@pytest.mark.parametrize(
    ("networks", "fragment"),
    [
        (["8.8.8.0/24"], "public address"),
        (["127.0.0.1/32"], "loopback"),
        (["169.254.0.0/16"], "link-local"),
        (["224.0.0.0/24"], "multicast"),
        (["240.0.0.0/24"], "reserved"),
        (["0.0.0.0/0"], "whole internet"),
        (["10.0.0.0/15"], "at most 65,536"),
        (["10.0.0.1/24"], "host bits"),
        (["not-a-network"], "not an address"),
        ([], "at least one network"),
        (["fe80::/64"], "link-local"),
    ],
)
def test_networks_palisade_never_scans(networks: list[str], fragment: str) -> None:
    with pytest.raises(ScopeError, match=fragment):
        check_scope(networks, [], allow_public=False)


def test_public_addresses_only_when_the_deployment_allows_them() -> None:
    nets, _ = check_scope(["8.8.8.0/24"], [], allow_public=True)
    assert nets == [ipaddress.ip_network("8.8.8.0/24")]
    with pytest.raises(ScopeError, match="loopback"):  # some things never, allowed or not
        check_scope(["127.0.0.0/8"], [], allow_public=True)


def test_exclusions_must_sit_inside_and_leave_something() -> None:
    with pytest.raises(ScopeError, match="not inside"):
        check_scope(["10.0.0.0/24"], ["10.1.0.0/24"], allow_public=False)
    with pytest.raises(ScopeError, match="leave nothing"):
        check_scope(["10.0.0.0/24"], ["10.0.0.0/23"], allow_public=False)


def test_targets_default_to_the_whole_scope_and_stay_inside_it() -> None:
    scope = [ipaddress.ip_network("10.0.0.0/24")]
    assert check_targets([], scope) == scope
    assert [str(t) for t in check_targets(["10.0.0.5/32"], scope)] == ["10.0.0.5/32"]
    with pytest.raises(ScopeError, match="outside this scope"):
        check_targets(["10.0.1.5/32"], scope)
    with pytest.raises(ScopeError, match="outside this scope"):
        check_targets(["10.0.0.0/23"], scope)  # larger than the scope


def at(day: int, hour: int, minute: int = 0) -> datetime:
    """A time in UTC on 2026-12-14 (a Monday) plus ``day`` days."""
    return datetime(2026, 12, 14 + day, hour, minute, tzinfo=UTC)


def test_daytime_hours() -> None:
    hours = Hours(WEEKDAYS, 9 * 60, 17 * 60, "UTC")
    assert hours.is_open(at(0, 9))
    assert hours.is_open(at(4, 16, 59))
    assert not hours.is_open(at(0, 17))
    assert not hours.is_open(at(5, 12))  # Saturday
    assert hours.next_open(at(4, 18)) == at(7, 9)  # Friday evening: next Monday morning
    assert hours.describe() == "Mon to Fri, 09:00 to 17:00, UTC"


def test_overnight_hours_belong_to_the_day_they_start() -> None:
    hours = Hours(1 << 4, 22 * 60, 5 * 60, "UTC")  # Friday night only
    assert hours.is_open(at(4, 23))
    assert hours.is_open(at(5, 4, 59))  # Saturday early morning: Friday's window
    assert not hours.is_open(at(5, 23))  # Saturday night is not Friday's
    assert not hours.is_open(at(0, 3))  # Monday early: Sunday's window, which is off
    assert "(overnight)" in hours.describe()


def test_hours_follow_the_scope_time_zone() -> None:
    hours = Hours(127, 22 * 60, 23 * 60, "America/Chicago")  # UTC-6 in December
    assert hours.is_open(at(1, 4, 30))  # 22:30 in Chicago
    assert not hours.is_open(at(1, 22, 30))


@pytest.mark.parametrize(
    ("args", "fragment"),
    [
        ((0, 0, 60, "UTC"), "at least one day"),
        ((127, 60, 60, "UTC"), "must differ"),
        ((127, 0, 60, "Nowhere/Here"), "not a time zone"),
    ],
)
def test_hours_that_make_no_sense(args: tuple[int, int, int, str], fragment: str) -> None:
    with pytest.raises(ScopeError, match=fragment):
        Hours(*args)
