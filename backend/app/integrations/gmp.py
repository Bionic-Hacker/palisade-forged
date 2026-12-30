"""Greenbone's management protocol (GMP), read-only (ADR-0017).

Greenbone Community Edition's manager, gvmd, speaks GMP: XML commands and responses over TLS,
not HTTP. Palisade Forged signs in as a GMP user with Greenbone's built-in ``Observer`` role,
which can read only the tasks it is named an observer of (``make greenbone`` sets this up), and
uses four commands:

* ``get_version``   the protocol version (the authenticated health check, with authenticate)
* ``authenticate``  the login, first on every connection
* ``get_tasks``     the scan tasks the observer may read, and each one's last finished report
* ``get_reports``   one finished report's scanned hosts and its results, CVE by CVE

The connection gets the protections app.integrations.safe_http gives HTTP: the address is
resolved once and vetted (SSRF, DNS rebinding), and a credential is sent only to a server whose
certificate is verified or pinned. A pin is compared, in constant time, before a single byte is
written. Responses are capped in size and time, and parsed with defusedxml: no DTDs, no entity
expansion, no external references (XXE, billion laughs).

Everything Greenbone returns is untrusted input: parsed defensively and truncated to the column
sizes it is stored in. Only results that name a CVE become findings in this slice; how much of a
read could not be used is counted, never silently dropped.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import re
import socket
import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import TracebackType
from typing import Any
from xml.etree.ElementTree import Element, TreeBuilder  # nosec B405  # types, builder only

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import DefusedXMLParser, ParseError

from app.integrations.probe import IPNetwork, Resolver, Target, _system_resolver, vet_addresses
from app.integrations.safe_http import Tls, TransportError, UntrustedServerError
from app.integrations.wazuh import split_login

DEFAULT_PORT = 9390
MAX_RESPONSE_BYTES = 64 * 1024 * 1024  # a large report, with details, stays well inside this
MIN_QOD = 70  # Greenbone's own default: below this, a result is more likely a false positive
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")
OID_PATTERN = re.compile(r"^[0-9]+(\.[0-9]+){3,40}$")
UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
PORT_PATTERN = re.compile(r"^(?P<port>\d{1,5})/(?P<protocol>tcp|udp)$")


class GmpError(TransportError):
    """Greenbone answered, but not as hoped. ``str()`` is safe to show and store."""


class GmpAuthError(GmpError):
    pass


# --- the connection --------------------------------------------------------------------------


class _Depth(TreeBuilder):
    """A tree builder that knows when the response's root element has closed."""

    def __init__(self) -> None:
        super().__init__()
        self.depth = 0
        self.done = False

    def start(self, tag: str, attrs: dict[str, str]) -> Element:
        self.depth += 1
        return super().start(tag, attrs)

    def end(self, tag: str) -> Element:
        self.depth -= 1
        if self.depth == 0:
            self.done = True
        return super().end(tag)


def _parser(builder: _Depth) -> DefusedXMLParser:
    return DefusedXMLParser(
        target=builder, forbid_dtd=True, forbid_entities=True, forbid_external=True
    )


class GmpConnection:
    """One TLS connection to gvmd at one vetted address. Use as a context manager."""

    def __init__(
        self,
        target: Target,
        *,
        tls: Tls,
        timeout_seconds: float,
        allow_loopback: bool,
        egress_networks: Sequence[IPNetwork] = (),
        resolver: Resolver = _system_resolver,
        max_bytes: int = MAX_RESPONSE_BYTES,
        connect: Callable[..., socket.socket] = socket.create_connection,
        require_trust: bool = True,
    ) -> None:
        if target.scheme != "https":
            raise UntrustedServerError("a login is only ever sent over https")
        if require_trust and not tls.trusted:
            raise UntrustedServerError(
                "the server's certificate is neither verified nor pinned: pin it first"
            )
        # Untrusted: only a reachability check that sends no login (get_version) may use it.
        self.trusted = tls.trusted
        self.target = target
        self._timeout = timeout_seconds
        self._max_bytes = max_bytes
        try:
            addresses = resolver(target.host, target.port)
        except OSError:
            raise TransportError("the host name does not resolve") from None
        # Raises UnsafeTargetError: the caller audits it as a refused address.
        self.ip = vet_addresses(
            addresses, allow_loopback=allow_loopback, egress_networks=egress_networks
        )
        context = ssl.create_default_context()
        if tls.pin_sha256 is not None or not tls.verify:
            # A pin replaces the CA check: only that exact certificate is accepted, compared
            # below after the handshake and before anything is written. With neither a pin nor
            # verification, the connection is untrusted and can carry no login (sign_in refuses).
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        raw: socket.socket | None = None
        try:
            raw = connect((str(self.ip), target.port), timeout=timeout_seconds)
            self._sock = context.wrap_socket(raw, server_hostname=target.host)
        except TimeoutError:
            self._close_raw(raw)
            raise TransportError("timed out") from None
        except ConnectionRefusedError:
            self._close_raw(raw)
            raise TransportError("connection refused or unreachable") from None
        except ssl.SSLCertVerificationError:
            self._close_raw(raw)
            raise TransportError("TLS verification failed") from None
        except (ssl.SSLError, OSError):
            self._close_raw(raw)
            raise TransportError("the TLS handshake failed") from None
        if tls.pin_sha256 is not None:
            der = self._sock.getpeercert(binary_form=True) or b""
            presented = hashlib.sha256(der).hexdigest()
            if not hmac.compare_digest(presented, tls.pin_sha256):
                self.close()
                raise TransportError("the server's certificate does not match the pinned one")

    @staticmethod
    def _close_raw(raw: socket.socket | None) -> None:
        if raw is not None:
            raw.close()

    def __enter__(self) -> GmpConnection:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        with contextlib.suppress(AttributeError, OSError):  # never opened, or already gone
            self._sock.close()

    def command(self, xml: bytes) -> Element:
        """Send one command and read its whole response, within the time and size caps."""
        deadline = time.monotonic() + self._timeout
        try:
            self._sock.settimeout(self._timeout)
            self._sock.sendall(xml)
            builder = _Depth()
            parser = _parser(builder)
            received = 0
            while not builder.done:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TransportError("timed out")
                self._sock.settimeout(remaining)
                chunk = self._sock.recv(65536)
                if not chunk:
                    raise TransportError("the connection closed mid-response")
                received += len(chunk)
                if received > self._max_bytes:
                    raise TransportError("the response was too large")
                parser.feed(chunk)
            root: Element = parser.close()
            return root
        except TimeoutError:
            raise TransportError("timed out") from None
        except (DefusedXmlException, ParseError):
            raise GmpError("Greenbone's answer was not safe, well-formed XML") from None
        except (ssl.SSLError, OSError):
            raise TransportError("the connection failed") from None


# --- what Greenbone reports ------------------------------------------------------------------


@dataclass(frozen=True)
class GmpTask:
    task_id: str
    name: str
    status: str
    last_report_id: str | None
    last_report_at: datetime | None


@dataclass(frozen=True)
class NetworkVulnerability:
    """One finding from one result: per host, port, test and CVE, or per host, port and test
    for a result that names no CVE (ADR-0020)."""

    finding_id: str  # host|port|oid|cve, or host|port|oid: stable across scans and reports
    host_ip: str
    host_name: str | None
    port: int | None  # None for a host-level result ("general/tcp", "package")
    protocol: str | None
    port_label: str  # what Greenbone printed, e.g. "443/tcp", "general/tcp"
    nvt_oid: str
    nvt_name: str
    cve: str | None  # None: a result without a CVE (a weak cipher, a default login...)
    severity: str | None
    score: float | None
    qod: int | None
    solution_type: str | None
    solution: str | None
    detected_at: datetime | None
    task_id: str
    report_id: str


@dataclass
class NetworkSnapshot:
    """What the observer's tasks last reported.

    ``complete`` only when every task's last finished report was read in full. A finding
    resolves only when its host was scanned in one of those reports and it was not reported
    again (a host that is no longer scanned proves nothing about its findings).
    """

    findings: list[NetworkVulnerability] = field(default_factory=list)
    scanned_hosts: set[str] = field(default_factory=set)
    complete: bool = True
    reason: str | None = None
    tasks: int = 0
    reports: int = 0
    results: int = 0  # results at or above the QoD floor with a severity above zero
    without_cve: int = 0  # of those, results that name no CVE (imported under ADR-0020)

    @property
    def seen(self) -> frozenset[str]:
        return frozenset(f.finding_id for f in self.findings)

    def incomplete(self, reason: str) -> None:
        if self.complete:
            self.complete = False
            self.reason = reason[:150]


def _text(node: Element | None, path: str, limit: int) -> str | None:
    if node is None:
        return None
    child = node.find(path)
    if child is None or child.text is None:
        return None
    value = child.text.strip()
    return value[:limit] or None


def _when(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _score(value: str | None) -> float | None:
    try:
        score = float(value) if value is not None else None
    except ValueError:
        return None
    if score is None or not 0.0 <= score <= 10.0:
        return None
    return round(score, 1)


def severity_for_score(score: float | None) -> str | None:
    """Greenbone's and CVSS's own bands. Zero is a log entry, not a vulnerability."""
    if score is None or score <= 0.0:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _tags(nvt: Element) -> dict[str, str]:
    raw = _text(nvt, "tags", 20_000) or ""
    out: dict[str, str] = {}
    for part in raw.split("|"):
        key, sep, value = part.partition("=")
        if sep and key.strip():
            out[key.strip()] = value.strip()
    return out


def parse_result(result: Element, task_id: str, report_id: str) -> list[NetworkVulnerability]:
    """One GMP result, as one finding per CVE it names, or one finding for a result that names
    none (ADR-0020). Nothing for a result without a host or a valid test."""
    host = result.find("host")
    ip = _ip(host.text if host is not None else None)
    nvt = result.find("nvt")
    if ip is None or nvt is None:
        return []
    oid = (nvt.get("oid") or "").strip()
    if not OID_PATTERN.fullmatch(oid):
        return []
    cves = sorted(
        {
            cve
            for cve in (
                (ref.get("id") or "").strip().upper()
                for ref in nvt.iter("ref")
                if (ref.get("type") or "").lower() == "cve"
            )
            if CVE_PATTERN.fullmatch(cve)
        }
    )
    port_label = (_text(result, "port", 64) or "general/tcp").lower()
    match = PORT_PATTERN.fullmatch(port_label)
    port = int(match.group("port")) if match else None
    if port is not None and not 0 < port < 65536:
        port = None
    protocol = match.group("protocol") if match and port is not None else None
    score = _score(_text(result, "severity", 16))
    qod_text = _text(result, "qod/value", 8)
    qod = int(qod_text) if qod_text and qod_text.isdigit() and int(qod_text) <= 100 else None
    tags = _tags(nvt)
    solution_node = nvt.find("solution")
    solution = (
        solution_node.text.strip()[:2000]
        if solution_node is not None and solution_node.text and solution_node.text.strip()
        else (tags.get("solution") or None)
    )
    solution_type = (
        (solution_node.get("type") if solution_node is not None else None)
        or tags.get("solution_type")
        or None
    )
    host_name = _text(host, "hostname", 255) if host is not None else None
    name = _text(nvt, "name", 500) or _text(result, "name", 500) or oid
    detected_at = _when(_text(result, "modification_time", 40)) or _when(
        _text(result, "creation_time", 40)
    )
    out = []
    named: list[str | None] = list(cves) or [None]  # one finding without a CVE (ADR-0020)
    for cve in named:
        out.append(
            NetworkVulnerability(
                finding_id=(
                    f"{ip}|{port_label}|{oid}|{cve}" if cve else f"{ip}|{port_label}|{oid}"
                )[:256],
                host_ip=ip,
                host_name=host_name,
                port=port,
                protocol=protocol,
                port_label=port_label,
                nvt_oid=oid[:64],
                nvt_name=name,
                cve=cve,
                severity=severity_for_score(score),
                score=score,
                qod=qod,
                solution_type=solution_type[:32] if solution_type else None,
                solution=solution[:2000] if solution else None,
                detected_at=detected_at,
                task_id=task_id,
                report_id=report_id,
            )
        )
    return out


def _count(node: Element | None, path: str) -> int | None:
    value = _text(node, path, 16) if node is not None else None
    return int(value) if value is not None and value.isdigit() else None


# --- the client ------------------------------------------------------------------------------


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


class GmpClient:
    """Reads from gvmd as one observer. The caller owns the connection."""

    def __init__(self, connection: GmpConnection, credential: str | None) -> None:
        """``credential`` is ``username:password``; None for a reachability check only."""
        self._conn = connection
        self._username, self._password = split_login(credential) if credential else ("", "")
        self._signed_in = False
        self.role: str | None = None  # what gvmd's answer to the sign-in names

    @property
    def username(self) -> str:
        return self._username

    def _ok(self, root: Element, command: str) -> Element:
        status = root.get("status", "")
        if root.tag != f"{command}_response":
            raise GmpError(f"Greenbone answered {command} with something else")
        if not status.startswith("2"):
            text = (root.get("status_text") or "refused")[:120]
            if status == "400" and command == "authenticate":
                raise GmpAuthError("Greenbone refused the login")
            raise GmpError(f"Greenbone refused {command} ({status}: {text})")
        return root

    def _run(self, command: str, xml: str) -> Element:
        return self._ok(self._conn.command(xml.encode()), command)

    def sign_in(self) -> None:
        if self._signed_in:
            return
        if not self._password:
            raise GmpAuthError("no login stored")
        if not self._conn.trusted:
            raise UntrustedServerError(
                "the server's certificate is neither verified nor pinned: pin it first"
            )
        root = self._run(
            "authenticate",
            "<authenticate><credentials>"
            f"<username>{_escape(self._username)}</username>"
            f"<password>{_escape(self._password)}</password>"
            "</credentials></authenticate>",
        )
        self.role = _text(root, "role", 64)
        self._signed_in = True

    def version(self) -> str:
        root = self._run("get_version", "<get_version/>")
        return _text(root, "version", 32) or "unknown"

    def tasks(self) -> list[GmpTask]:
        self.sign_in()
        root = self._run(
            "get_tasks", '<get_tasks filter="rows=-1 apply_overrides=0" usage_type="scan"/>'
        )
        out = []
        for task in root.findall("task"):
            task_id = (task.get("id") or "").strip()
            if not UUID_PATTERN.fullmatch(task_id):
                continue
            report = task.find("last_report/report")
            report_id = (report.get("id") or "").strip() if report is not None else ""
            out.append(
                GmpTask(
                    task_id=task_id,
                    name=_text(task, "name", 200) or task_id,
                    status=_text(task, "status", 32) or "unknown",
                    last_report_id=report_id if UUID_PATTERN.fullmatch(report_id) else None,
                    last_report_at=_when(_text(report, "scan_end", 40))
                    or _when(_text(report, "timestamp", 40)),
                )
            )
        return out

    def read_report(self, snapshot: NetworkSnapshot, task: GmpTask, limit: int) -> None:
        """Add one finished report's scanned hosts and CVE results to the snapshot."""
        report_id = task.last_report_id
        if report_id is None:
            return
        # Every result at or above the QoD floor with a severity above zero (log entries are
        # not vulnerabilities), without overrides, all of them: the counts below prove it.
        # result_hosts_only=0 lists every scanned host, not only hosts with a matching result:
        # gvmd's default (1) leaves out a host scanned clean, and a fixed finding there could
        # then never resolve (measured on gvmd 26.43; see ADR-0017).
        query = (
            f"apply_overrides=0 result_hosts_only=0 min_qod={MIN_QOD} severity>0 rows=-1 first=1"
        )
        root = self._run(
            "get_reports",
            f'<get_reports report_id="{report_id}" filter="{query}" details="1" '
            'ignore_pagination="1"/>',
        )
        outer = root.find("report")
        report = outer.find("report") if outer is not None else None
        if report is None:
            snapshot.incomplete(f"task {task.name}: its last report could not be read")
            return
        snapshot.reports += 1
        status = _text(report, "scan_run_status", 32)
        if status is not None and status.lower() not in {"done"}:
            snapshot.incomplete(f"task {task.name}: its last report is {status.lower()}")
        for host in report.findall("host"):
            ip = _ip(_text(host, "ip", 64) or host.text)
            if ip is not None:
                snapshot.scanned_hosts.add(ip)
        results = report.find("results")
        items = results.findall("result") if results is not None else []
        expected = _count(report, "result_count/filtered")
        if expected is None:
            snapshot.incomplete(f"task {task.name}: the report does not say how many results")
        elif expected != len(items):
            snapshot.incomplete(f"task {task.name}: {len(items)} of {expected} results arrived")
        for item in items:
            snapshot.results += 1
            parsed = parse_result(item, task.task_id, report_id)
            if parsed and parsed[0].cve is None:
                snapshot.without_cve += 1
            for finding in parsed:
                if len(snapshot.findings) >= limit:
                    snapshot.incomplete(f"more than {limit} findings: raise the limit")
                    return
                snapshot.findings.append(finding)

    def snapshot(self, limit: int) -> NetworkSnapshot:
        snapshot = NetworkSnapshot()
        tasks = self.tasks()
        snapshot.tasks = len(tasks)
        for task in tasks:
            self.read_report(snapshot, task, limit)
        # The same problem from two tasks that scan one host is one finding.
        unique: dict[str, NetworkVulnerability] = {}
        for finding in snapshot.findings:
            unique.setdefault(finding.finding_id, finding)
        snapshot.findings = list(unique.values())
        return snapshot


# --- starting scans (ADR-0023) ---------------------------------------------------------------

# Roles a scan login must never have: Palisade refuses to scan with an account that could do
# anything else in Greenbone.
ADMIN_ROLES = frozenset({"admin", "super admin"})


@dataclass(frozen=True)
class TaskState:
    status: str  # gvmd's words: New, Requested, Queued, Running, Stop Requested, Stopped, Done...
    progress: int | None
    report_id: str | None

    @property
    def done(self) -> bool:
        return self.status.lower() == "done"

    @property
    def ended_without_finishing(self) -> bool:
        return self.status.lower() in {"stopped", "interrupted"}


def _created_id(root: Element, what: str) -> str:
    created = (root.get("id") or "").strip()
    if not UUID_PATTERN.fullmatch(created):
        raise GmpError(f"Greenbone created the {what} but gave no usable id")
    return created


class GmpScanner(GmpClient):
    """Starts and stops scans as Greenbone's scan-only account (ADR-0023).

    The commands it sends: create_target, create_task, modify_task (only to name the Observer,
    because gvmd ignores observers inside create_task), start_task, stop_task and get_tasks for
    one task. It never deletes, and it refuses to sign in as an administrator.
    """

    def sign_in(self) -> None:
        super().sign_in()
        if (self.role or "").strip().lower() in ADMIN_ROLES:
            raise GmpAuthError(
                f"the scan login {self.username} is a Greenbone administrator: Palisade scans "
                "only with the scan-only account (make greenbone)"
            )

    def create_target(
        self, name: str, hosts: Sequence[str], exclude: Sequence[str], port_list_id: str
    ) -> str:
        self.sign_in()
        excluded = f"<exclude_hosts>{_escape(','.join(exclude))}</exclude_hosts>" if exclude else ""
        root = self._run(
            "create_target",
            f"<create_target><name>{_escape(name)}</name>"
            f"<hosts>{_escape(','.join(hosts))}</hosts>{excluded}"
            f'<port_list id="{_escape(port_list_id)}"/>'
            "<comment>Created by Palisade Forged for a scan inside an approved scope</comment>"
            "</create_target>",
        )
        return _created_id(root, "target")

    def create_task(self, name: str, target_id: str, config_id: str, scanner_id: str) -> str:
        self.sign_in()
        root = self._run(
            "create_task",
            f"<create_task><name>{_escape(name)}</name>"
            "<comment>Created by Palisade Forged for a scan inside an approved scope</comment>"
            f'<config id="{_escape(config_id)}"/><target id="{_escape(target_id)}"/>'
            f'<scanner id="{_escape(scanner_id)}"/></create_task>',
        )
        return _created_id(root, "task")

    def share(self, task_id: str, observer: str) -> None:
        """Name the read-only Observer on the task, so the next sync reads its report."""
        self.sign_in()
        self._run(
            "modify_task",
            f'<modify_task task_id="{_escape(task_id)}">'
            f"<observers>{_escape(observer)}</observers></modify_task>",
        )

    def start(self, task_id: str) -> str | None:
        self.sign_in()
        root = self._run("start_task", f'<start_task task_id="{_escape(task_id)}"/>')
        report = _text(root, "report_id", 40)
        return report if report and UUID_PATTERN.fullmatch(report) else None

    def stop(self, task_id: str) -> None:
        self.sign_in()
        self._run("stop_task", f'<stop_task task_id="{_escape(task_id)}"/>')

    def state(self, task_id: str) -> TaskState:
        self.sign_in()
        root = self._run("get_tasks", f'<get_tasks task_id="{_escape(task_id)}"/>')
        task = root.find("task")
        if task is None or (task.get("id") or "") != task_id:
            raise GmpError("Greenbone no longer shows the scan's task")
        progress_text = _text(task, "progress", 8)
        try:
            progress: int | None = max(0, min(100, int(progress_text or "")))
        except ValueError:
            progress = None
        report = task.find("current_report/report")
        if report is None:
            report = task.find("last_report/report")
        report_id = (report.get("id") or "").strip() if report is not None else ""
        return TaskState(
            status=_text(task, "status", 32) or "unknown",
            progress=progress,
            report_id=report_id if UUID_PATTERN.fullmatch(report_id) else None,
        )


def describe(snapshot: NetworkSnapshot) -> str:
    """One line for the sync detail: what was read, and what was left out and why."""
    text = (
        f"{snapshot.tasks} tasks, {snapshot.reports} reports, {len(snapshot.scanned_hosts)} "
        f"hosts scanned, {snapshot.results} results (QoD {MIN_QOD}%+)"
    )
    if snapshot.without_cve:
        text += f", {snapshot.without_cve} without a CVE"
    return text


def task_summary(tasks: list[GmpTask]) -> dict[str, Any]:
    finished = [t for t in tasks if t.last_report_id is not None]
    return {"tasks": len(tasks), "with_a_finished_report": len(finished)}
