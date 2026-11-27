"""The integration health probe: one outbound HTTPS request, made safely (ADR-0006, CWE-918).

Palisade Forged calls addresses that people type in, which is the setup for server-side request
forgery: point an "integration" at the cloud metadata service, at the database, or at an internal
admin page, and let the server fetch it. The probe defends in layers:

* the address is parsed strictly: https only (http only outside deployed environments), no
  credentials in the URL, a real host, a real port. The path is the connector's, never the user's;
* the host is resolved once and every address is checked. Link-local (which includes the cloud
  metadata service), multicast, unspecified and reserved ranges are always refused, and loopback
  is refused when deployed. An egress allow-list of networks narrows it further (enterprise);
* the connection goes to the vetted IP address, pinned, with TLS verified against the original
  host name: a DNS answer that changes between check and connect (rebinding) cannot redirect it;
* redirects are never followed, time is capped, and at most 64 KiB of the response is read;
* the stored credential is never sent. The probe proves the endpoint is up, so a mistyped or
  malicious address cannot harvest a credential. Authenticated checks come with each connector's
  client in Phase 2;
* errors are reported as a short category ("timed out", "TLS verification failed"), never as
  raw exception text, so the probe cannot be used to read internal responses.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

import urllib3
from urllib3.exceptions import (
    ConnectTimeoutError,
    NewConnectionError,
    ProtocolError,
    ReadTimeoutError,
    SSLError,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_BODY_BYTES = 64 * 1024

# Never reachable through a probe, in any environment.
_ALWAYS_BLOCKED: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",  # "this network"
        "169.254.0.0/16",  # link-local, including 169.254.169.254 (cloud metadata)
        "100.100.100.200/32",  # Alibaba Cloud metadata
        "192.0.0.0/24",  # IETF protocol assignments
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, including broadcast
        "::/128",
        "fe80::/10",  # IPv6 link-local
        "ff00::/8",  # IPv6 multicast
        "fd00:ec2::254/128",  # AWS metadata over IPv6
    )
)
_LOOPBACK: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


class ProbeOutcome(StrEnum):
    HEALTHY = "HEALTHY"  # answered 2xx, or 401/403 (up, and asking for credentials)
    DEGRADED = "DEGRADED"  # answered, but not well (404 at the health path, 5xx, a redirect)
    DOWN = "DOWN"  # no usable answer


@dataclass(frozen=True)
class ProbeResult:
    outcome: ProbeOutcome
    detail: str
    status_code: int | None = None
    latency_ms: int | None = None


class UnsafeTargetError(ValueError):
    """The address is refused before any connection is made."""


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int


Resolver = Callable[[str, int], Sequence[str]]


def _system_resolver(host: str, port: int) -> Sequence[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def parse_target(base_url: str, *, allow_http: bool, default_port: int | None) -> Target:
    try:
        parts = urlsplit(base_url.strip())
        port = parts.port
    except ValueError:
        raise UnsafeTargetError("not a valid URL") from None
    allowed = {"https", "http"} if allow_http else {"https"}
    if parts.scheme not in allowed:
        raise UnsafeTargetError("the address must start with https://")
    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError("credentials do not belong in the address")
    if not parts.hostname:
        raise UnsafeTargetError("the address has no host")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise UnsafeTargetError("give the server address only, without a path")
    if port is None:
        port = default_port or (443 if parts.scheme == "https" else 80)
    return Target(scheme=parts.scheme, host=parts.hostname.lower(), port=port)


def vet_addresses(
    addresses: Sequence[str],
    *,
    allow_loopback: bool,
    egress_networks: Sequence[IPNetwork] = (),
) -> IPAddress:
    """Every resolved address must be allowed (one bad answer taints the name); returns the
    address to connect to."""
    if not addresses:
        raise UnsafeTargetError("the host name does not resolve")
    vetted: list[IPAddress] = []
    for raw in addresses:
        ip = ipaddress.ip_address(raw.split("%", 1)[0])  # drop an IPv6 zone index
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if any(ip in net for net in _ALWAYS_BLOCKED if net.version == ip.version):
            raise UnsafeTargetError("that address is not allowed")
        if not allow_loopback and any(ip in net for net in _LOOPBACK if net.version == ip.version):
            raise UnsafeTargetError("that address is not allowed")
        if egress_networks and not any(
            ip in net for net in egress_networks if net.version == ip.version
        ):
            raise UnsafeTargetError("that address is outside the allowed integration networks")
        vetted.append(ip)
    return vetted[0]


def _classify(status: int) -> tuple[ProbeOutcome, str]:
    if 200 <= status < 300:
        return ProbeOutcome.HEALTHY, f"responded {status}"
    if status in (401, 403):
        return ProbeOutcome.HEALTHY, f"responded {status}: up, and asks for credentials"
    if 300 <= status < 400:
        return ProbeOutcome.DEGRADED, f"responded {status}: a redirect (not followed)"
    if status == 404:
        return ProbeOutcome.DEGRADED, "responded 404 at the health path"
    return ProbeOutcome.DEGRADED, f"responded {status}"


def probe(
    target: Target,
    *,
    path: str,
    verify_tls: bool,
    timeout_seconds: float,
    allow_loopback: bool,
    egress_networks: Sequence[IPNetwork] = (),
    resolver: Resolver = _system_resolver,
) -> ProbeResult:
    try:
        addresses = resolver(target.host, target.port)
    except OSError:
        return ProbeResult(ProbeOutcome.DOWN, "the host name does not resolve")
    ip = vet_addresses(addresses, allow_loopback=allow_loopback, egress_networks=egress_networks)

    timeout = urllib3.Timeout(connect=timeout_seconds, read=timeout_seconds)
    host_header = target.host if target.port in (80, 443) else f"{target.host}:{target.port}"
    pool: urllib3.HTTPConnectionPool
    if target.scheme == "https":
        pool = urllib3.HTTPSConnectionPool(
            str(ip),
            target.port,
            timeout=timeout,
            retries=False,
            maxsize=1,
            # Pinned to the vetted IP; TLS still proves the original name (SNI and certificate).
            server_hostname=target.host,
            assert_hostname=target.host if verify_tls else False,
            cert_reqs=ssl.CERT_REQUIRED if verify_tls else ssl.CERT_NONE,
        )
    else:
        # Plain http exists only for lab tools outside deployed environments: parse_target
        # refuses http:// whenever allow_http is False, which IntegrationService sets for every
        # deployed environment (pinned by test_deployed_environments_refuse_plain_http).
        # nosemgrep: python.lang.security.audit.network.http-not-https-connection.http-not-https-connection  # noqa: E501
        pool = urllib3.HTTPConnectionPool(
            str(ip), target.port, timeout=timeout, retries=False, maxsize=1
        )
    started = time.monotonic()
    try:
        response = pool.request(
            "GET",
            path,
            headers={"Host": host_header, "User-Agent": "PalisadeForged-HealthProbe/1"},
            redirect=False,
            retries=False,
            preload_content=False,
        )
        try:
            response.read(MAX_BODY_BYTES)  # bounded: drain a little, never the whole body
        finally:
            response.release_conn()
        status = response.status
    except NewConnectionError:
        # Before ConnectTimeoutError: urllib3 makes NewConnectionError a subclass of it.
        return ProbeResult(ProbeOutcome.DOWN, "connection refused or unreachable")
    except (ConnectTimeoutError, ReadTimeoutError):
        return ProbeResult(ProbeOutcome.DOWN, "timed out")
    except SSLError:
        return ProbeResult(ProbeOutcome.DOWN, "TLS verification failed")
    except (ProtocolError, urllib3.exceptions.HTTPError, OSError):
        return ProbeResult(ProbeOutcome.DOWN, "the connection failed")
    finally:
        pool.close()
    latency = int((time.monotonic() - started) * 1000)
    outcome, detail = _classify(status)
    return ProbeResult(outcome, detail, status_code=status, latency_ms=latency)
