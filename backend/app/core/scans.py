"""The rules of a scan scope (ADR-0023): which networks may be scanned, and when.

Pure functions, no database: the service, the approval executor and the tests share them.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_ADDRESSES = 65_536  # one scope: a /16, or the same spread over several networks
MAX_NETWORKS = 64
DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
ALL_DAYS = 127


class ScopeError(ValueError):
    """A scope or target that breaks a rule. ``str()`` says which, for the person."""


def _network(value: str) -> Network:
    try:
        return ipaddress.ip_network(value.strip(), strict=True)
    except ValueError:
        try:
            ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            raise ScopeError(f"{value!r} is not an address or network") from None
        raise ScopeError(
            f"{value!r} has host bits set: write the network address, e.g. "
            f"{ipaddress.ip_network(value.strip(), strict=False)}"
        ) from None


def _check_allowed(net: Network, allow_public: bool) -> None:
    if net.prefixlen == 0:
        raise ScopeError("a scope cannot be the whole internet")
    for refused, why in (
        (net.is_loopback, "loopback"),
        (net.is_link_local, "link-local (where cloud metadata services live)"),
        (net.is_multicast, "multicast"),
        (net.is_unspecified, "unspecified"),
        (net.is_reserved, "reserved"),
    ):
        if refused:
            raise ScopeError(f"{net} is {why}: Palisade never scans it")
    if not allow_public and net.is_global:
        raise ScopeError(
            f"{net} is a public address: scanning hosts you do not own can be unlawful, so "
            "this deployment refuses it (PALISADE_SCAN_ALLOW_PUBLIC)"
        )


def collapse(networks: Iterable[Network]) -> list[Network]:
    v4 = [n for n in networks if isinstance(n, ipaddress.IPv4Network)]
    v6 = [n for n in networks if isinstance(n, ipaddress.IPv6Network)]
    return [*ipaddress.collapse_addresses(v4), *ipaddress.collapse_addresses(v6)]


def parse_networks(values: Sequence[str], *, allow_public: bool, what: str) -> list[Network]:
    if len(values) > MAX_NETWORKS:
        raise ScopeError(f"at most {MAX_NETWORKS} {what}")
    nets = [_network(v) for v in values if v.strip()]
    for net in nets:
        _check_allowed(net, allow_public)
    return collapse(nets)


def address_count(networks: Iterable[Network]) -> int:
    return sum(n.num_addresses for n in networks)


def check_scope(
    networks: Sequence[str], excluded: Sequence[str], *, allow_public: bool
) -> tuple[list[Network], list[Network]]:
    nets = parse_networks(networks, allow_public=allow_public, what="networks")
    if not nets:
        raise ScopeError("a scope needs at least one network")
    if address_count(nets) > MAX_ADDRESSES:
        raise ScopeError(
            f"a scope holds at most {MAX_ADDRESSES:,} addresses; this one has "
            f"{address_count(nets):,}"
        )
    # Exclusions are checked as networks, but may be anything inside or outside the scope.
    excl = parse_networks(excluded, allow_public=True, what="exclusions")
    for e in excl:
        if not any(e.version == n.version and e.overlaps(n) for n in nets):
            raise ScopeError(f"the exclusion {e} is not inside the scope's networks")
    if all(any(n.version == e.version and n.subnet_of(e) for e in excl) for n in nets):  # type: ignore[arg-type]
        raise ScopeError("the exclusions leave nothing to scan")
    return nets, excl


def check_targets(targets: Sequence[str], scope_networks: Sequence[Network]) -> list[Network]:
    """A scan's targets: inside the scope's networks. Empty means the whole scope."""
    if not targets:
        return list(scope_networks)
    nets = parse_networks(targets, allow_public=True, what="targets")
    for t in nets:
        if not any(t.version == n.version and t.subnet_of(n) for n in scope_networks):  # type: ignore[arg-type]
            raise ScopeError(f"{t} is outside this scope")
    if not nets:
        raise ScopeError("name at least one address or network to scan")
    return nets


def check_timezone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ScopeError(f"{name!r} is not a time zone (for example America/Chicago)") from None


@dataclass(frozen=True)
class Hours:
    """When a scope's scans may run: days of the week (Monday = bit 0) and minutes after local
    midnight. An end at or before the start runs overnight, and belongs to the day it starts."""

    days: int
    start_minute: int
    end_minute: int
    timezone: str

    def __post_init__(self) -> None:
        if not 1 <= self.days <= ALL_DAYS:
            raise ScopeError("choose at least one day")
        if not (0 <= self.start_minute <= 1439 and 1 <= self.end_minute <= 1440):
            raise ScopeError("the hours must be within a day")
        if self.start_minute == self.end_minute:
            raise ScopeError("the start and end must differ")
        check_timezone(self.timezone)

    def _on(self, weekday: int) -> bool:
        return bool(self.days & (1 << (weekday % 7)))

    def is_open(self, at: datetime) -> bool:
        local = at.astimezone(ZoneInfo(self.timezone))
        minute = local.hour * 60 + local.minute
        day = local.weekday()
        if self.start_minute < self.end_minute:
            return self._on(day) and self.start_minute <= minute < self.end_minute
        return (self._on(day) and minute >= self.start_minute) or (
            self._on(day - 1) and minute < self.end_minute
        )

    def next_open(self, at: datetime) -> datetime | None:
        """When the hours next open (``at`` itself if they are open now), within eight days."""
        if self.is_open(at):
            return at
        zone = ZoneInfo(self.timezone)
        local = at.astimezone(zone)
        for offset in range(0, 9):
            day = (local + timedelta(days=offset)).date()
            if not self._on(day.weekday()):
                continue
            start = datetime(
                day.year, day.month, day.day, self.start_minute // 60, self.start_minute % 60,
                tzinfo=zone,
            )  # fmt: skip
            if start > local:
                return start
        return None

    def describe(self) -> str:
        days = ", ".join(d for i, d in enumerate(DAY_NAMES) if self._on(i))
        if self.days == ALL_DAYS:
            days = "every day"
        elif self.days == 0b0011111:
            days = "Mon to Fri"
        elif self.days == 0b1100000:
            days = "Sat and Sun"

        def hhmm(m: int) -> str:
            return f"{m // 60:02d}:{m % 60:02d}"

        overnight = " (overnight)" if self.end_minute <= self.start_minute else ""
        return (
            f"{days}, {hhmm(self.start_minute)} to {hhmm(self.end_minute)}{overnight}, "
            f"{self.timezone}"
        )
