"""A stand-in Greenbone manager (gvmd) speaking GMP over real TLS, with a self-signed
certificate like a lab Greenbone's.

It answers the commands Palisade Forged's connector sends (authenticate, get_version, get_tasks,
get_reports) and, for the scan-only account, the ones that start scans (create_target,
create_task, modify_task, start_task, stop_task; ADR-0023), in the XML shapes of GMP 22.x. Each
account may send only its role's commands, and sees only its own tasks and those it observes,
like gvmd. It records every byte it receives (so a test can prove a login was or was not sent),
and can be changed mid-test: tasks and results added or removed, the login rotated, a report left
unfinished or cut short. A scan advances one step each time its task is read.

It imports nothing from Palisade Forged, so CI can also run it on its own as the Greenbone the
smoke test talks to:

    python fake_gmp.py --listen 0.0.0.0:9390 --control 0.0.0.0:9391 --user palisade:secret
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def self_signed(common_name: str = "gvmd") -> tuple[bytes, bytes, str]:
    """(certificate PEM, key PEM, SHA-256 of the DER certificate as hex)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name), x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        hashlib.sha256(der).hexdigest(),
    )


@dataclass
class Result:
    host: str
    port: str
    oid: str
    name: str
    severity: float
    cves: list[str]
    qod: int = 80
    hostname: str | None = None
    solution: str | None = "Update the affected software to the latest version."
    solution_type: str = "VendorFix"


def result(
    host: str,
    cves: list[str],
    *,
    port: str = "443/tcp",
    oid: str | None = None,
    name: str | None = None,
    severity: float = 7.5,
    **extra: Any,
) -> Result:
    digest = int(hashlib.sha256(f"{host}|{port}|{','.join(cves)}".encode()).hexdigest(), 16)
    oid = oid or f"1.3.6.1.4.1.25623.1.0.{digest % 900000 + 100000}"
    return Result(
        host=host,
        port=port,
        oid=oid,
        name=name or f"Vulnerable service ({', '.join(cves) or 'no CVE'})",
        severity=severity,
        cves=cves,
        **extra,
    )


@dataclass
class Report:
    report_id: str
    hosts: list[str]
    results: list[Result]
    status: str = "Done"
    short_by: int = 0  # claim more results than are sent (a cut-short read)


@dataclass
class Task:
    task_id: str
    name: str
    report: Report | None
    status: str = "Done"
    owner: str | None = None  # None: a task arranged by the test, visible to every account
    observers: set[str] = field(default_factory=set)
    target_id: str | None = None
    progress: int = -1
    steps_left: int = 0


@dataclass
class Target:
    target_id: str
    name: str
    hosts: list[str]
    exclude: list[str]
    owner: str


OBSERVER_COMMANDS = frozenset({"get_tasks", "get_reports"})
SCANNER_COMMANDS = frozenset(
    {"get_tasks", "create_target", "create_task", "modify_task", "start_task", "stop_task"}
)
ROLE_COMMANDS = {"Observer": OBSERVER_COMMANDS, "Palisade Scanner": SCANNER_COMMANDS}


@dataclass
class FakeGmp:
    host: str
    port: int
    sha256: str
    users: dict[str, str] = field(
        default_factory=lambda: {
            "palisade": "observer-secret",
            "palisade-scanner": "scanner-secret",
            "admin": "admin-secret",
        }
    )
    roles: dict[str, str] = field(
        default_factory=lambda: {
            "palisade": "Observer",
            "palisade-scanner": "Palisade Scanner",
            "admin": "Admin",
        }
    )
    tasks: list[Task] = field(default_factory=list)
    targets: dict[str, Target] = field(default_factory=dict)
    # What a scan finds, per host address; a scanned host with nothing here is clean.
    scan_results: dict[str, list[Result]] = field(default_factory=dict)
    scan_steps: int = 2  # reads of a running task before it is Done
    received: list[bytes] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    # Misbehaviour on demand.
    garbage: bytes | None = None  # send this instead of an answer
    refuse: str | None = None  # a command to refuse with status 403
    # Like gvmd: the feed's port list, scan configuration and scanner belong to the feed's owner,
    # and another account finds them only if they are shared with it (make greenbone does that
    # for the scan-only role). Empty: shared with no one, as on a lab set up before that step.
    feed_shared_with: set[str] = field(default_factory=lambda: {"palisade-scanner"})

    @property
    def url(self) -> str:
        return f"https://localhost:{self.port}"

    def login(self, user: str = "palisade") -> str:
        return f"{user}:{self.users[user]}"

    def add_task(self, name: str, hosts: list[str], results: list[Result], **kw: Any) -> Task:
        report = Report(str(uuid.uuid4()), hosts, results, **kw)
        task = Task(str(uuid.uuid4()), name, report)
        with self.lock:
            self.tasks.append(task)
        return task

    def rescan(self, task: Task, hosts: list[str], results: list[Result]) -> None:
        """A new finished report replaces the task's last one, as a new scan would."""
        with self.lock:
            task.report = Report(str(uuid.uuid4()), hosts, results)

    def scanner_tasks(self) -> list[Task]:
        with self.lock:
            return [t for t in self.tasks if t.owner is not None]

    def sent_password(self) -> bool:
        return any(b"<password>" in chunk for chunk in self.received)


# --- GMP -------------------------------------------------------------------------------------


def _ok(command: str, body: str = "", status: str = "200", text: str = "OK") -> bytes:
    return (
        f'<{command}_response status="{status}" status_text={quoteattr(text)}>'
        f"{body}</{command}_response>"
    ).encode()


def _result_xml(r: Result, index: int) -> str:
    refs = "".join(f'<ref type="cve" id={quoteattr(c)}/>' for c in r.cves)
    refs += '<ref type="url" id="https://example.invalid/advisory"/>'
    solution = (
        f"<solution type={quoteattr(r.solution_type)}>{escape(r.solution)}</solution>"
        if r.solution
        else ""
    )
    hostname = f"<hostname>{escape(r.hostname)}</hostname>" if r.hostname else "<hostname/>"
    tags = f"cvss_base_vector=AV:N/AC:L|summary={escape(r.name)}|solution_type={r.solution_type}"
    return (
        f'<result id="{uuid.uuid5(uuid.NAMESPACE_OID, f"{r.host}{r.port}{r.oid}{index}")}">'
        f"<name>{escape(r.name)}</name>"
        "<creation_time>2026-12-01T10:00:00Z</creation_time>"
        "<modification_time>2026-12-01T10:05:00Z</modification_time>"
        f'<host>{escape(r.host)}<asset asset_id=""/>{hostname}</host>'
        f"<port>{escape(r.port)}</port>"
        f'<nvt oid="{r.oid}"><type>nvt</type><name>{escape(r.name)}</name>'
        f"<family>General</family><cvss_base>{r.severity}</cvss_base>"
        f"<tags>{tags}</tags>{solution}<refs>{refs}</refs></nvt>"
        f"<threat>High</threat><severity>{r.severity}</severity>"
        f"<qod><value>{r.qod}</value><type>remote_banner</type></qod>"
        "<description>Installed version is vulnerable.</description>"
        "</result>"
    )


def _matches(r: Result, query: str) -> bool:
    min_qod = 70
    for part in query.split():
        if part.startswith("min_qod="):
            min_qod = int(part.split("=", 1)[1])
    return r.qod >= min_qod and r.severity > 0


def answer(state: FakeGmp, xml: bytes, session: dict[str, Any]) -> bytes:
    text = xml.decode(errors="replace").strip()
    command = text[1:].split(" ", 1)[0].split(">", 1)[0].split("/", 1)[0]
    with state.lock:
        state.commands.append(command)
    if state.garbage is not None:
        return state.garbage
    if state.refuse == command:
        return _ok(command, status="403", text="Permission denied")
    if command == "get_version":
        return _ok(command, "<version>22.7</version>")
    if command == "authenticate":
        user = text.split("<username>", 1)[-1].split("</username>", 1)[0]
        password = text.split("<password>", 1)[-1].split("</password>", 1)[0]
        if state.users.get(user) == password:
            session["user"] = user
            role = state.roles.get(user, "Observer")
            return _ok(command, f"<role>{escape(role)}</role><timezone>UTC</timezone>")
        return _ok(command, status="400", text="Authentication failed")
    if "user" not in session:
        return _ok(command, status="401", text="Authenticate first")
    user = session["user"]
    allowed = ROLE_COMMANDS.get(state.roles.get(user, "Observer"))
    if allowed is not None and command not in allowed:
        return _ok(command, status="400", text="Permission denied")
    if command in SCANNER_COMMANDS - {"get_tasks"}:
        return _scan_command(state, command, text, user)
    if command == "get_tasks":
        wanted = _attr(text, "task_id")
        with state.lock:
            tasks = [t for t in state.tasks if _visible(t, user)]
            if wanted is not None:
                tasks = [t for t in tasks if t.task_id == wanted]
                if not tasks:
                    return _ok(command, status="404", text="Failed to find task")
                _advance(state, tasks[0])
        body = ""
        for t in tasks:
            last = (
                f'<last_report><report id="{t.report.report_id}">'
                "<timestamp>2026-12-01T09:00:00Z</timestamp>"
                "<scan_start>2026-12-01T09:00:00Z</scan_start>"
                "<scan_end>2026-12-01T10:00:00Z</scan_end></report></last_report>"
                if t.report is not None
                else ""
            )
            body += (
                f'<task id="{t.task_id}"><name>{escape(t.name)}</name>'
                f"<status>{t.status}</status><progress>{t.progress}</progress>"
                f"<report_count>1</report_count>{last}</task>"
            )
        return _ok(command, body)
    if command == "get_reports":
        report_id = text.split('report_id="', 1)[-1].split('"', 1)[0]
        query = text.split('filter="', 1)[-1].split('"', 1)[0]
        with state.lock:
            report = next(
                (
                    t.report
                    for t in state.tasks
                    if t.report is not None
                    and t.report.report_id == report_id
                    and _visible(t, session["user"])
                ),
                None,
            )
        if report is None:
            return _ok(command, status="404", text="Failed to find report")
        chosen = [r for r in report.results if _matches(r, query)]
        results = "".join(_result_xml(r, i) for i, r in enumerate(chosen))
        # Like gvmd: unless the filter says result_hosts_only=0, a report lists only the hosts
        # with a result that matched the filter, so a host scanned clean is left out.
        listed = report.hosts
        if "result_hosts_only=0" not in query.split():
            with_results = {r.host for r in chosen}
            listed = [h for h in report.hosts if h in with_results]
        hosts = "".join(
            f"<host><ip>{escape(h)}</ip><start>2026-12-01T09:00:00Z</start></host>" for h in listed
        )
        claimed = len(chosen) + report.short_by
        inner = (
            f'<report id="{report.report_id}"><scan_run_status>{report.status}'
            f'</scan_run_status>{hosts}<results start="1" max="-1">{results}</results>'
            f"<result_count>{claimed}<full>{claimed}</full><filtered>{claimed}</filtered>"
            "</result_count></report>"
        )
        return _ok(command, f'<report id="{report.report_id}" format_id="xml">{inner}</report>')
    return _ok(command, status="400", text="Bogus command name")


def _attr(text: str, name: str) -> str | None:
    marker = f'{name}="'
    if marker not in text:
        return None
    return text.split(marker, 1)[1].split('"', 1)[0]


def _element(text: str, tag: str) -> str | None:
    if f"<{tag}>" not in text:
        return None
    return text.split(f"<{tag}>", 1)[1].split(f"</{tag}>", 1)[0]


def _visible(task: Task, user: str) -> bool:
    return task.owner is None or task.owner == user or user in task.observers


def _expand(hosts: list[str], exclude: list[str]) -> list[str]:
    out: list[str] = []
    skip = {str(a) for e in exclude for a in ipaddress.ip_network(e, strict=False)}
    for h in hosts:
        net = ipaddress.ip_network(h, strict=False)
        addresses = [net.network_address] if net.num_addresses == 1 else list(net.hosts())[:256]
        out += [str(a) for a in addresses if str(a) not in skip]
    return out


def _advance(state: FakeGmp, task: Task) -> None:
    """A read of a running scan moves it on, until it is Done with a report of what it found."""
    if task.status not in {"Requested", "Running"}:
        return
    if task.steps_left > 0:
        task.steps_left -= 1
        task.status = "Running"
        task.progress = 100 - 100 * task.steps_left // (state.scan_steps + 1)
        return
    target = state.targets[task.target_id or ""]
    hosts = _expand(target.hosts, target.exclude)
    found = [r for h in hosts for r in state.scan_results.get(h, [])]
    task.report = Report(str(uuid.uuid4()), hosts, found)
    task.status, task.progress = "Done", -1


def _scan_command(state: FakeGmp, command: str, text: str, user: str) -> bytes:
    with state.lock:
        if command == "create_target":
            port_list = text.split('<port_list id="', 1)[-1].split('"', 1)[0]
            if user not in state.feed_shared_with:
                return _ok(command, status="404", text=f"Failed to find port_list '{port_list}'")
            hosts = (_element(text, "hosts") or "").split(",")
            exclude = [h for h in (_element(text, "exclude_hosts") or "").split(",") if h]
            target = Target(str(uuid.uuid4()), _element(text, "name") or "", hosts, exclude, user)
            state.targets[target.target_id] = target
            return _ok(command, status="201", text="OK, resource created").replace(
                b"<create_target_response ",
                f'<create_target_response id="{target.target_id}" '.encode(),
            )
        if command == "create_task":
            target_id = text.split('<target id="', 1)[-1].split('"', 1)[0]
            if target_id not in state.targets or state.targets[target_id].owner != user:
                return _ok(command, status="404", text="Failed to find target")
            if user not in state.feed_shared_with:
                config = text.split('<config id="', 1)[-1].split('"', 1)[0]
                return _ok(command, status="404", text=f"Failed to find config '{config}'")
            # Like gvmd 26.43: <observers> inside create_task is ignored.
            task = Task(
                str(uuid.uuid4()), _element(text, "name") or "", None, "New", owner=user,
                target_id=target_id,
            )  # fmt: skip
            state.tasks.append(task)
            return _ok(command, status="201", text="OK, resource created").replace(
                b"<create_task_response ", f'<create_task_response id="{task.task_id}" '.encode()
            )
        task_id = _attr(text, "task_id")
        task = next((t for t in state.tasks if t.task_id == task_id and t.owner == user), None)
        if task is None:
            return _ok(command, status="404", text="Failed to find task")
        if command == "modify_task":
            names = (_element(text, "observers") or "").replace(",", " ").split()
            task.observers = {n for n in names if n in state.users}
            return _ok(command)
        if command == "start_task":
            if task.status in {"Requested", "Running"}:
                return _ok(command, status="400", text="Task is active already")
            task.status, task.progress, task.steps_left = "Requested", 0, state.scan_steps
            report_id = str(uuid.uuid4())
            return _ok(command, f"<report_id>{report_id}</report_id>", status="202")
        # stop_task
        if task.status in {"Requested", "Running"}:
            task.status, task.progress = "Stopped", -1
        return _ok(command, status="202")


def _serve(conn: ssl.SSLSocket, state: FakeGmp) -> None:
    session: dict[str, Any] = {}
    buffer = b""
    try:
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                return
            with state.lock:
                state.received.append(chunk)
            buffer += chunk
            # Each command is one complete element; the connector sends one at a time.
            text = buffer.decode(errors="replace").strip()
            if not text:
                continue
            tag = text[1:].split(" ", 1)[0].split(">", 1)[0].split("/", 1)[0]
            if not (text.endswith("/>") or text.endswith(f"</{tag}>")):
                continue
            conn.sendall(answer(state, buffer, session))
            buffer = b""
    except (OSError, ssl.SSLError):
        return
    finally:
        conn.close()


@contextmanager
def running_fake_gmp(
    *, common_name: str = "gvmd", host: str = "127.0.0.1", port: int = 0
) -> Iterator[FakeGmp]:
    cert, key, sha256 = self_signed(common_name)
    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
        cert_path.write_bytes(cert)
        key_path.write_bytes(key)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
    listener = socket.create_server((host, port))
    listener.settimeout(0.2)
    state = FakeGmp(host=host, port=listener.getsockname()[1], sha256=sha256)
    stop = threading.Event()

    def accept() -> None:
        while not stop.is_set():
            try:
                raw, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                conn = context.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError):
                raw.close()  # a client that refused our certificate: nothing was sent
                continue
            threading.Thread(target=_serve, args=(conn, state), daemon=True).start()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        yield state
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)


# --- run on its own (CI's Greenbone stand-in) -----------------------------------------------


def _control(state: FakeGmp) -> type[BaseHTTPRequestHandler]:
    """A small HTTP control port, for the smoke test to arrange scans (not part of GMP)."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def _reply(self, payload: object) -> None:
            data = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            self._reply(
                {
                    "sha256": state.sha256,
                    "tasks": len(state.tasks),
                    "scans": [
                        {"name": t.name, "status": t.status, "observers": sorted(t.observers)}
                        for t in state.scanner_tasks()
                    ],
                }
            )

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            if self.path == "/task":
                results = [result(**r) for r in body["results"]]
                task = state.add_task(body["name"], body["hosts"], results)
                self._reply({"task_id": task.task_id})
            elif self.path == "/scan-results":
                state.scan_results = {
                    host: [result(**r) for r in results]
                    for host, results in body["results"].items()
                }
                self._reply({"ok": True})
            elif self.path == "/rescan":
                task = next(t for t in state.tasks if t.task_id == body["task_id"])
                state.rescan(task, body["hosts"], [result(**r) for r in body["results"]])
                self._reply({"ok": True})
            else:
                self._reply({"error": "unknown"})

    return Handler


def main() -> None:  # pragma: no cover - CI's stand-in process
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="0.0.0.0:9390")  # nosec B104
    parser.add_argument("--control", default="127.0.0.1:9391")
    parser.add_argument("--user", default="palisade:observer-secret")
    parser.add_argument("--scanner", default="palisade-scanner:scanner-secret")
    parser.add_argument("--common-name", default="gvmd")
    args = parser.parse_args()
    host, port = args.listen.rsplit(":", 1)
    user, password = args.user.split(":", 1)
    with running_fake_gmp(common_name=args.common_name, host=host, port=int(port)) as state:
        scanner, scanner_password = args.scanner.split(":", 1)
        state.users = {user: password, scanner: scanner_password}
        state.roles = {user: "Observer", scanner: "Palisade Scanner"}
        chost, cport = args.control.rsplit(":", 1)
        server = ThreadingHTTPServer((chost, int(cport)), _control(state))
        print(f"stand-in gvmd on {args.listen}, sha256 {state.sha256}", flush=True)
        server.serve_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
