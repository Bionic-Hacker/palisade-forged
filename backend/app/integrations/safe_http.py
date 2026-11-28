"""Outbound HTTPS to a tenant's tools, made safely (ADR-0006, ADR-0009; CWE-918, CWE-295).

Every connection Palisade Forged makes to an address someone typed in goes through here: the
health probe, the certificate check, and each connector's API client. The defences of
app/integrations/probe.py apply to all of them:

* the address is parsed strictly (``parse_target``) and resolved once; every address it resolves
  to is vetted (``vet_addresses``), and the connection is pinned to the vetted IP, so DNS that
  changes between the check and the connection (rebinding) cannot redirect it;
* redirects are never followed, time is capped, and the response size is capped;
* errors become a short category, never raw exception text.

And one more, for connections that carry a credential: **the server must be trusted.** Either its
certificate chains to a public CA and names the host (``verify``), or it is exactly the
certificate an engineer pinned (``pin_sha256``, the SHA-256 of the certificate). A connection
that is neither refuses to send anything but an unauthenticated health probe, so a self-signed
lab tool never needs TLS verification switched off to be used safely.
"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import TracebackType

import urllib3
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.x509.oid import NameOID
from urllib3.exceptions import (
    ConnectTimeoutError,
    NewConnectionError,
    ProtocolError,
    ReadTimeoutError,
    SSLError,
)

from app.integrations.probe import IPNetwork, Resolver, Target, _system_resolver, vet_addresses

PIN_PATTERN = re.compile(r"^[0-9a-f]{64}$")
USER_AGENT = "PalisadeForged/1"


def normalise_pin(value: str) -> str:
    """Accept ``AB:CD:...`` (openssl's form) or plain hex; return 64 lowercase hex digits."""
    pin = value.strip().lower()
    for prefix in ("sha256:", "sha256=", "sha256 fingerprint="):
        pin = pin.removeprefix(prefix)
    pin = pin.replace(":", "").strip()
    if not PIN_PATTERN.fullmatch(pin):
        raise ValueError("a certificate fingerprint is 64 hexadecimal digits (SHA-256)")
    return pin


def display_pin(pin: str) -> str:
    """The colon-separated upper-case form openssl prints, so the two can be compared by eye."""
    return ":".join(pin[i : i + 2] for i in range(0, len(pin), 2)).upper()


@dataclass(frozen=True)
class Tls:
    verify: bool  # a public CA chain that names the host
    pin_sha256: str | None = None  # or exactly this certificate

    @property
    def trusted(self) -> bool:
        """May a credential be sent over this connection?"""
        return self.pin_sha256 is not None or self.verify


class TransportError(Exception):
    """The request did not complete. ``str()`` is a short, safe category for people to read."""


class UntrustedServerError(TransportError):
    """Refused before connecting: a credential would go to a server nobody vouched for."""


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    latency_ms: int


@dataclass(frozen=True)
class Certificate:
    sha256: str
    subject: str
    issuer: str
    self_signed: bool
    not_before: datetime
    not_after: datetime
    dns_names: tuple[str, ...]
    key: str


def _name(name: x509.Name) -> str:
    cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn:
        return str(cn[0].value)[:200]
    return name.rfc4514_string()[:200] or "(empty)"


def describe_certificate(der: bytes) -> Certificate:
    cert = x509.load_der_x509_certificate(der)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = tuple(sans.get_values_for_type(x509.DNSName))[:20]
    except x509.ExtensionNotFound:
        dns_names = ()
    public_key = cert.public_key()
    if isinstance(public_key, RSAPublicKey):
        key = f"RSA {public_key.key_size}"
    elif isinstance(public_key, EllipticCurvePublicKey):
        key = f"EC {public_key.curve.name}"
    else:
        key = type(public_key).__name__.removesuffix("PublicKey")
    return Certificate(
        sha256=hashlib.sha256(der).hexdigest(),
        subject=_name(cert.subject),
        issuer=_name(cert.issuer),
        self_signed=cert.subject == cert.issuer,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        dns_names=dns_names,
        key=key,
    )


class SafeSession:
    """Connections to one vetted address. Resolve once, connect only to what was vetted.

    Use as a context manager; every request reuses the same pinned IP and TLS policy.
    """

    def __init__(
        self,
        target: Target,
        *,
        tls: Tls,
        timeout_seconds: float,
        allow_loopback: bool,
        egress_networks: Sequence[IPNetwork] = (),
        resolver: Resolver = _system_resolver,
        require_trust: bool = True,
    ) -> None:
        if target.scheme == "https" and require_trust and not tls.trusted:
            raise UntrustedServerError(
                "the server's certificate is neither verified nor pinned: pin it first"
            )
        if target.scheme != "https" and require_trust:
            # Plain http exists only for lab tools outside deployed environments (parse_target).
            raise UntrustedServerError("a login is only ever sent over https")
        self.target = target
        self.tls = tls
        self._timeout = urllib3.Timeout(connect=timeout_seconds, read=timeout_seconds)
        try:
            addresses = resolver(target.host, target.port)
        except OSError:
            raise TransportError("the host name does not resolve") from None
        # Raises UnsafeTargetError: the caller audits it as a refused address.
        self.ip = vet_addresses(
            addresses, allow_loopback=allow_loopback, egress_networks=egress_networks
        )
        self._pool = self._make_pool()

    def _make_pool(self) -> urllib3.HTTPConnectionPool:
        t = self.target
        if t.scheme != "https":
            # Lab only: parse_target refuses http:// in deployed environments.
            # nosemgrep: python.lang.security.audit.network.http-not-https-connection.http-not-https-connection  # noqa: E501
            return urllib3.HTTPConnectionPool(
                str(self.ip), t.port, timeout=self._timeout, retries=False, maxsize=1
            )
        if self.tls.pin_sha256 is not None:
            # The pin replaces the CA check: only that exact certificate is accepted, whoever
            # issued it. urllib3 compares the digest in constant time after the handshake and
            # before a single byte of the request is sent (tests/unit/test_safe_http.py proves a
            # different certificate is refused with nothing sent).
            # nosemgrep: python.lang.security.audit.network.disabled-cert-validation.disabled-cert-validation  # noqa: E501
            return urllib3.HTTPSConnectionPool(
                str(self.ip),
                t.port,
                timeout=self._timeout,
                retries=False,
                maxsize=1,
                server_hostname=t.host,
                cert_reqs=ssl.CERT_NONE,
                assert_hostname=False,
                assert_fingerprint=self.tls.pin_sha256,
            )
        return urllib3.HTTPSConnectionPool(
            str(self.ip),
            t.port,
            timeout=self._timeout,
            retries=False,
            maxsize=1,
            server_hostname=t.host,
            assert_hostname=t.host if self.tls.verify else False,
            cert_reqs=ssl.CERT_REQUIRED if self.tls.verify else ssl.CERT_NONE,
        )

    def __enter__(self) -> SafeSession:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._pool.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        max_bytes: int,
    ) -> Response:
        t = self.target
        host_header = t.host if t.port in (80, 443) else f"{t.host}:{t.port}"
        sent = {"Host": host_header, "User-Agent": USER_AGENT, **(headers or {})}
        started = time.monotonic()
        try:
            response = self._pool.request(
                method,
                path,
                headers=sent,
                body=body,
                redirect=False,
                retries=False,
                preload_content=False,
            )
            try:
                data = response.read(max_bytes + 1)
            finally:
                response.release_conn()
        except NewConnectionError:
            # Before ConnectTimeoutError: urllib3 makes NewConnectionError a subclass of it.
            raise TransportError("connection refused or unreachable") from None
        except (ConnectTimeoutError, ReadTimeoutError):
            raise TransportError("timed out") from None
        except SSLError as exc:
            if "fingerprint" in str(exc).lower():
                raise TransportError(
                    "the server's certificate does not match the pinned one"
                ) from None
            raise TransportError("TLS verification failed") from None
        except (ProtocolError, urllib3.exceptions.HTTPError, OSError):
            raise TransportError("the connection failed") from None
        if len(data) > max_bytes:
            raise TransportError("the response was too large")
        latency = int((time.monotonic() - started) * 1000)
        return Response(status=response.status, body=data, latency_ms=latency)


def fetch_certificate(
    target: Target,
    *,
    timeout_seconds: float,
    allow_loopback: bool,
    egress_networks: Sequence[IPNetwork] = (),
    resolver: Resolver = _system_resolver,
) -> Certificate:
    """The certificate the server presents, unverified, so an engineer can decide to pin it.

    Only a TLS handshake: nothing is sent, nothing is read beyond the certificate.
    """
    if target.scheme != "https":
        raise TransportError("only an https address has a certificate")
    try:
        addresses = resolver(target.host, target.port)
    except OSError:
        raise TransportError("the host name does not resolve") from None
    ip = vet_addresses(addresses, allow_loopback=allow_loopback, egress_networks=egress_networks)
    context = ssl.create_default_context()
    context.check_hostname = False
    # Deliberately unverified: this reads a self-signed certificate so a person can compare its
    # fingerprint with the one on the server and pin it. Nothing is sent over this connection.
    context.verify_mode = ssl.CERT_NONE
    try:
        with (
            socket.create_connection((str(ip), target.port), timeout=timeout_seconds) as raw,
            context.wrap_socket(raw, server_hostname=target.host) as tls,
        ):
            der = tls.getpeercert(binary_form=True)
    except TimeoutError:
        raise TransportError("timed out") from None
    except ConnectionRefusedError:
        raise TransportError("connection refused or unreachable") from None
    except (ssl.SSLError, OSError):
        raise TransportError("the TLS handshake failed") from None
    if not der:  # pragma: no cover - a TLS server always presents a certificate
        raise TransportError("the server presented no certificate")
    return describe_certificate(der)
