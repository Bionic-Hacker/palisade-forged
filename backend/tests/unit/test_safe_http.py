"""Outbound HTTPS with certificate pinning (ADR-0009): a login goes only to a trusted server."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from app.integrations.probe import Target, UnsafeTargetError, parse_target
from app.integrations.safe_http import (
    SafeSession,
    Tls,
    TransportError,
    UntrustedServerError,
    display_pin,
    fetch_certificate,
    normalise_pin,
)
from tests.fake_wazuh import FakeWazuh, running_fake_wazuh

pytestmark = pytest.mark.security

NET = {"timeout_seconds": 3.0, "allow_loopback": True}


@pytest.fixture
def wazuh() -> Iterator[FakeWazuh]:
    with running_fake_wazuh() as server:
        yield server


def _target(server: FakeWazuh) -> Target:
    return parse_target(server.url, allow_http=False, default_port=55000)


def test_a_pinned_certificate_is_trusted_exactly(wazuh: FakeWazuh) -> None:
    with SafeSession(_target(wazuh), tls=Tls(verify=False, pin_sha256=wazuh.sha256), **NET) as s:
        response = s.request("GET", "/", max_bytes=4096)
    assert response.status == 401  # reached the server: it asks for a token


def test_a_different_certificate_is_refused_before_anything_is_sent(wazuh: FakeWazuh) -> None:
    wrong = "0" * 64
    with (
        SafeSession(_target(wazuh), tls=Tls(verify=False, pin_sha256=wrong), **NET) as s,
        pytest.raises(TransportError, match="does not match the pinned one"),
    ):
        s.request("GET", "/", headers={"Authorization": "Basic c2VjcmV0"}, max_bytes=4096)
    assert wazuh.requests == []  # the handshake ended the connection: no request, no login


def test_an_unverified_unpinned_server_is_never_trusted_with_a_login(wazuh: FakeWazuh) -> None:
    with pytest.raises(UntrustedServerError, match="pin it first"):
        SafeSession(_target(wazuh), tls=Tls(verify=False), **NET)
    assert not Tls(verify=False).trusted
    assert Tls(verify=True).trusted
    assert Tls(verify=False, pin_sha256="a" * 64).trusted


def test_ca_verification_rejects_a_self_signed_server(wazuh: FakeWazuh) -> None:
    with (
        SafeSession(_target(wazuh), tls=Tls(verify=True), **NET) as s,
        pytest.raises(TransportError, match="TLS verification failed"),
    ):
        s.request("GET", "/", max_bytes=4096)


def test_plain_http_never_carries_a_login() -> None:
    target = parse_target("http://127.0.0.1:9", allow_http=True, default_port=None)
    with pytest.raises(UntrustedServerError, match="only ever sent over https"):
        SafeSession(target, tls=Tls(verify=True), **NET)


def test_the_presented_certificate_is_read_for_comparison(wazuh: FakeWazuh) -> None:
    cert = fetch_certificate(_target(wazuh), **NET)
    assert cert.sha256 == wazuh.sha256
    assert (cert.subject, cert.issuer, cert.self_signed) == (
        "wazuh.manager",
        "wazuh.manager",
        True,
    )
    assert "wazuh.manager" in cert.dns_names
    assert cert.key == "EC secp256r1"
    assert wazuh.requests == []  # a handshake only: nothing was sent


def test_reading_a_certificate_still_vets_the_address() -> None:
    target = Target("https", "metadata.example", 443)
    with pytest.raises(UnsafeTargetError):
        fetch_certificate(target, **NET, resolver=lambda host, port: ["169.254.169.254"])
    with pytest.raises(UnsafeTargetError):
        SafeSession(
            target,
            tls=Tls(verify=True),
            **NET,
            resolver=lambda host, port: ["169.254.169.254"],
        )


def test_a_closed_port_is_reported_plainly() -> None:
    target = Target("https", "127.0.0.1", 9)
    with pytest.raises(TransportError, match="refused or unreachable"):
        fetch_certificate(target, **NET)
    with (
        SafeSession(target, tls=Tls(verify=True), **NET) as s,
        pytest.raises(TransportError, match="refused or unreachable"),
    ):
        s.request("GET", "/", max_bytes=10)


def test_responses_are_size_capped(wazuh: FakeWazuh) -> None:
    with (
        SafeSession(_target(wazuh), tls=Tls(verify=False, pin_sha256=wazuh.sha256), **NET) as s,
        pytest.raises(TransportError, match="too large"),
    ):
        s.request("GET", "/", max_bytes=5)


@pytest.mark.parametrize(
    "raw",
    [
        "AB:" * 31 + "AB",
        "ab" * 32,
        "  sha256:" + "AB" * 32,
        "SHA256=" + "ab" * 32,
        "sha256 Fingerprint=" + "AB:" * 31 + "AB",  # openssl x509 -fingerprint -sha256
    ],
)
def test_fingerprints_are_accepted_in_the_forms_people_paste(raw: str) -> None:
    assert normalise_pin(raw) == "ab" * 32


@pytest.mark.parametrize("raw", ["", "ab" * 31, "zz" * 32, "ab" * 33])
def test_malformed_fingerprints_are_refused(raw: str) -> None:
    with pytest.raises(ValueError, match="64 hexadecimal digits"):
        normalise_pin(raw)


def test_fingerprints_display_as_openssl_prints_them() -> None:
    assert display_pin("0a1b" + "00" * 30).startswith("0A:1B:00")
