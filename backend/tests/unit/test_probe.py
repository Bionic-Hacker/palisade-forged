"""The SSRF-safe health probe (ADR-0006, CWE-918), against a real local HTTP server."""

from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest

from app.integrations.probe import (
    ProbeOutcome,
    Target,
    UnsafeTargetError,
    parse_target,
    probe,
    vet_addresses,
)


class _Handler(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, dict[str, str]]]] = []
    routes: ClassVar[dict[str, int]] = {}

    def do_GET(self) -> None:
        _Handler.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
        if self.path == "/slow":
            time.sleep(3)
        if self.path == "/huge":
            self.send_response(200)
            self.send_header("Content-Length", str(50 * 1024 * 1024))
            self.end_headers()
            try:
                for _ in range(50 * 16):
                    self.wfile.write(b"x" * 65536)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        status = _Handler.routes.get(self.path, 200)
        self.send_response(status)
        if status in (301, 302):
            self.send_header("Location", "/redirected")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args: object) -> None:
        pass


class _Server(ThreadingHTTPServer):
    # Request threads are joined on close: a daemon thread still writing to stderr when the
    # interpreter exits aborts the whole pytest process (seen in CI as a fatal error at shutdown).
    daemon_threads = False


@pytest.fixture
def server() -> Iterator[int]:
    _Handler.seen = []
    _Handler.routes = {"/401": 401, "/302": 302, "/404": 404, "/500": 500}
    httpd = _Server(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()  # waits for request threads (a /slow one sleeps) before the test ends
    thread.join()


def _local(port: int, host: str = "127.0.0.1") -> Target:
    return Target(scheme="http", host=host, port=port)


def _run(port: int, path: str, **kwargs: object):  # type: ignore[no-untyped-def]
    options: dict[str, object] = {
        "verify_tls": True,
        "timeout_seconds": 1.0,
        "allow_loopback": True,
    }
    options.update(kwargs)
    target = options.pop("target", _local(port))
    return probe(target, path=path, **options)  # type: ignore[arg-type]


# --- Parsing ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "error"),
    [
        ("ftp://wazuh.lab", "https://"),
        ("file:///etc/passwd", "https://"),
        ("http://wazuh.lab", "https://"),  # http refused when deployed
        ("https://admin:pw@wazuh.lab", "credentials"),
        ("https://wazuh.lab/api/../../admin", "without a path"),
        ("https://wazuh.lab/?q=1", "without a path"),
        ("https://", "no host"),
        ("https://wazuh.lab:99999", "valid URL"),
    ],
)
def test_addresses_are_parsed_strictly(url: str, error: str) -> None:
    with pytest.raises(UnsafeTargetError, match=error):
        parse_target(url, allow_http=False, default_port=55000)


def test_the_connector_port_is_the_default() -> None:
    assert parse_target("https://Wazuh.Lab", allow_http=False, default_port=55000) == Target(
        "https", "wazuh.lab", 55000
    )
    assert (
        parse_target("https://wazuh.lab:8443/", allow_http=False, default_port=55000).port == 8443
    )


# --- Address vetting -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",  # cloud metadata
        "fd00:ec2::254",  # AWS metadata, IPv6
        "::ffff:169.254.169.254",  # metadata, IPv4-mapped
        "100.100.100.200",  # Alibaba metadata
        "0.0.0.0",  # noqa: S104 - an address the probe must refuse, not a bind
        "224.0.0.1",
        "255.255.255.255",
        "fe80::1",
    ],
)
def test_metadata_and_special_addresses_are_always_refused(address: str) -> None:
    with pytest.raises(UnsafeTargetError):
        vet_addresses([address], allow_loopback=True)


def test_loopback_is_refused_when_deployed() -> None:
    with pytest.raises(UnsafeTargetError):
        vet_addresses(["127.0.0.1"], allow_loopback=False)
    with pytest.raises(UnsafeTargetError):
        vet_addresses(["::1"], allow_loopback=False)


def test_one_bad_answer_taints_the_name() -> None:
    """DNS can return several addresses; an attacker mixes one internal one in."""
    with pytest.raises(UnsafeTargetError):
        vet_addresses(["10.0.0.5", "169.254.169.254"], allow_loopback=False)


def test_lab_networks_are_allowed_by_default() -> None:
    assert str(vet_addresses(["192.168.1.20"], allow_loopback=False)) == "192.168.1.20"


def test_the_egress_allow_list_narrows_it() -> None:
    tools = [ipaddress.ip_network("10.20.0.0/16")]
    assert str(vet_addresses(["10.20.3.4"], allow_loopback=False, egress_networks=tools))
    with pytest.raises(UnsafeTargetError, match="outside"):
        vet_addresses(["192.168.1.20"], allow_loopback=False, egress_networks=tools)


def test_a_name_that_does_not_resolve_is_down_not_an_error() -> None:
    def fail(host: str, port: int) -> list[str]:
        raise OSError("no such host")

    result = probe(
        Target("https", "nowhere.invalid", 443),
        path="/",
        verify_tls=True,
        timeout_seconds=1.0,
        allow_loopback=False,
        resolver=fail,
    )
    assert (result.outcome, result.detail) == (ProbeOutcome.DOWN, "the host name does not resolve")


# --- The request -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "outcome", "status"),
    [
        ("/", ProbeOutcome.HEALTHY, 200),
        ("/401", ProbeOutcome.HEALTHY, 401),
        ("/404", ProbeOutcome.DEGRADED, 404),
        ("/500", ProbeOutcome.DEGRADED, 500),
    ],
)
def test_responses_are_classified(
    server: int, path: str, outcome: ProbeOutcome, status: int
) -> None:
    result = _run(server, path)
    assert (result.outcome, result.status_code) == (outcome, status)
    assert result.latency_ms is not None


def test_redirects_are_never_followed(server: int) -> None:
    result = _run(server, "/302")
    assert result.outcome is ProbeOutcome.DEGRADED
    assert "not followed" in result.detail
    assert [p for p, _ in _Handler.seen] == ["/302"]  # /redirected was never requested


def test_the_vetted_address_is_pinned_and_the_name_is_kept(server: int) -> None:
    """The resolver is consulted once; the connection goes to the vetted IP with the original
    Host header, so a DNS answer that changes later cannot redirect the request."""
    calls: list[str] = []

    def resolver(host: str, port: int) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"]

    result = _run(server, "/", target=_local(server, "wazuh.lab.example"), resolver=resolver)
    assert result.outcome is ProbeOutcome.HEALTHY
    assert calls == ["wazuh.lab.example"]
    assert _Handler.seen[0][1]["host"] == f"wazuh.lab.example:{server}"


def test_no_credential_is_ever_sent(server: int) -> None:
    _run(server, "/")
    headers = _Handler.seen[0][1]
    assert "authorization" not in headers
    assert "cookie" not in headers


def test_time_is_capped(server: int) -> None:
    started = time.monotonic()
    result = _run(server, "/slow")
    assert result.outcome is ProbeOutcome.DOWN
    assert result.detail == "timed out"
    assert time.monotonic() - started < 2.5


def test_a_huge_response_is_not_read(server: int) -> None:
    started = time.monotonic()
    result = _run(server, "/huge")
    assert result.outcome is ProbeOutcome.HEALTHY
    assert time.monotonic() - started < 2.0


def test_a_closed_port_is_down() -> None:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    result = _run(port, "/")
    assert result.outcome is ProbeOutcome.DOWN
    assert result.detail == "connection refused or unreachable"


def test_a_tls_failure_is_reported_as_a_category(server: int) -> None:
    """Speaking TLS to a plain-HTTP server: the detail is a category, never raw error text."""
    result = _run(server, "/", target=Target("https", "127.0.0.1", server))
    assert result.outcome is ProbeOutcome.DOWN
    assert result.detail in {"TLS verification failed", "the connection failed"}
