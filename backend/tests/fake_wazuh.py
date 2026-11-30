"""A stand-in Wazuh server API over real TLS, with a self-signed certificate (like a lab Wazuh).

It implements the four endpoints the connector uses, records every request it receives (so a
test can prove a login was or was not sent), and can be changed mid-test: agents added, removed,
the login rotated, a path forbidden.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import ssl
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

TOKEN = "fake-wazuh-jwt"


def self_signed(common_name: str = "wazuh.manager") -> tuple[bytes, bytes, str]:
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


def agent(agent_id: str, name: str, status: str = "active", **extra: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": agent_id,
        "name": name,
        "ip": extra.pop("ip", f"10.0.0.{int(agent_id) + 10}"),
        "status": status,
        "os": {"name": "Ubuntu", "version": "24.04 LTS", "platform": "ubuntu"},
        "version": "Wazuh v4.14.11",
        "group": ["default"],
        "dateAdd": "2026-11-01T10:00:00+00:00",
        "lastKeepAlive": "2026-11-27T22:00:00+00:00",
    }
    item.update(extra)
    return item


def alert(
    alert_id: str,
    *,
    at: str = "2026-11-28T21:00:00.000+0000",
    level: int = 5,
    rule_id: str = "5710",
    title: str = "sshd: Attempt to login using a non-existent user",
    agent_id: str = "001",
    agent_name: str = "dc01.corp.example",
    mitre: tuple[str, ...] = ("T1110.001",),
    palisade_tenant: str | None = None,
) -> dict[str, Any]:
    """One alert document as the Wazuh indexer stores it (wazuh-alerts-*). With
    ``palisade_tenant``, one raised from that tenant's Palisade audit trail (ADR-0011)."""
    doc: dict[str, Any] = {
        "timestamp": at,
        "id": alert_id,
        "rule": {
            "id": rule_id,
            "level": level,
            "description": title,
            "groups": ["sshd", "authentication_failed"],
            "mitre": {"id": list(mitre), "tactic": ["Credential Access"] if mitre else []},
        },
        "agent": {"id": agent_id, "name": agent_name, "ip": "10.0.0.11"},
        "location": "/var/log/auth.log",
        "full_log": "Nov 28 21:00:00 dc01 sshd[1]: Invalid user admin from 203.0.113.9",
    }
    if palisade_tenant is not None:
        doc["data"] = {"palisade": {"event": "audit", "tenant": palisade_tenant}}
    return doc


def vuln(
    agent_id: str,
    cve: str,
    package: str = "openssl",
    version: str = "3.0.7-27.amzn2023",
    *,
    arch: str = "x86_64",
    severity: str = "High",
    score: float = 7.5,
    condition: str | None = "Package less than 3.0.8-1.amzn2023",
    agent_name: str = "dc01.corp.example",
) -> dict[str, Any]:
    """One document as Wazuh 4.14 stores it in wazuh-states-vulnerabilities-*, with its _id
    (agent, package and CVE together, as Wazuh builds it)."""
    source: dict[str, Any] = {
        "agent": {"id": agent_id, "name": agent_name, "type": "Wazuh", "version": "v4.14.11"},
        "package": {"name": package, "version": version, "architecture": arch, "type": "rpm"},
        "vulnerability": {
            "id": cve,
            "severity": severity,
            "score": {"base": score, "version": "3.1"},
            "category": "Packages",
            "classification": "CVSS",
            "description": f"{package}: an issue tracked as {cve}.",
            "detected_at": "2026-11-30T10:00:00.000Z",
            "published_at": "2024-01-15T00:00:00Z",
            "enumeration": "CVE",
            "reference": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "under_evaluation": False,
            "scanner": {"vendor": "Wazuh", "source": "National Vulnerability Database"},
        },
        "wazuh": {"cluster": {"name": "wazuh.manager"}, "schema": {"version": "1.0.0"}},
    }
    if condition is not None:
        source["vulnerability"]["scanner"]["condition"] = condition
    return {"_id": f"{agent_id}_{package}-{version}-{arch}_{cve}", "_source": source}


def _epoch_ms(value: str) -> int:
    text = value.replace("Z", "+00:00")
    if text[-5] in "+-" and text[-3] != ":":
        text = f"{text[:-2]}:{text[-2:]}"
    return int(dt.datetime.fromisoformat(text).timestamp() * 1000)


@dataclass
class FakeWazuh:
    url: str
    sha256: str
    username: str = "palisade"
    password: str = "Read-only-Lab-1!"  # nosec B105
    agents: list[dict[str, Any]] = field(default_factory=list)
    forbidden: set[str] = field(default_factory=set)
    sign_in_delay: float = 0.0  # Wazuh's sign-in is slow on a busy machine
    alerts: list[dict[str, Any]] = field(default_factory=list)  # the indexer's wazuh-alerts-*
    searches: list[dict[str, Any]] = field(default_factory=list)
    search_error: dict[str, Any] | None = None  # answer every search with this 400 body
    # "both" answers as the server API and the indexer; "api" or "indexer" answers the other's
    # requests the way the real one does (a tool registered against the wrong address).
    role: str = "both"
    # The vulnerability state index (wazuh-states-vulnerabilities-*); None: not created yet.
    vulnerabilities: list[dict[str, Any]] | None = None
    # Other vulnerability indices an integration may be pointed at (palisade-fixture-*), by name.
    vulnerability_indices: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    vuln_fail_on_page: int | None = None  # answer this scroll page (1 = the second) with 500
    vuln_shard_failure: bool = False  # report a failed shard on the first page
    vuln_page_size: int | None = None  # override the requested page size
    scrolls: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    scrolls_cleared: list[str] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)

    @property
    def login(self) -> str:
        return f"{self.username}:{self.password}"

    def authorizations(self) -> list[str]:
        return [r["headers"].get("authorization", "") for r in self.requests]


def _handler(state: FakeWazuh) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def _reply(self, status: int, payload: object | None = None) -> None:
            body = b"" if payload is None else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _record(self) -> tuple[str, dict[str, list[str]]]:
            parts = urlsplit(self.path)
            state.requests.append(
                {
                    "method": self.command,
                    "path": parts.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                }
            )
            return parts.path, parse_qs(parts.query)

        def _bearer_ok(self) -> bool:
            return self.headers.get("Authorization") == f"Bearer {TOKEN}"

        def _indexer(self, path: str) -> None:
            if state.role == "api":
                return self._reply(
                    401, {"title": "Unauthorized", "detail": "No authorization token provided"}
                )
            expected = base64.b64encode(f"{state.username}:{state.password}".encode()).decode()
            if self.headers.get("Authorization") != f"Basic {expected}":
                return self._reply(401, {"error": "Unauthorized"})
            if "/wazuh-alerts-*" in state.forbidden:
                return self._reply(403, {"error": "no permissions"})
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            state.searches.append(body)
            if state.search_error is not None:
                return self._reply(400, state.search_error)
            query = body.get("query", {}).get("bool", {})
            filters = query.get("filter", [])
            # The tenant guard (wazuh_indexer._query): drop alerts naming another Palisade tenant.
            keep_tenant = None
            for clause in query.get("must_not", []):
                for term in clause.get("bool", {}).get("must_not", []):
                    keep_tenant = term.get("term", {}).get("data.palisade.tenant", keep_tenant)
            min_level = 0
            since = None
            for f in filters:
                ranges = f.get("range", {})
                if "rule.level" in ranges:
                    min_level = ranges["rule.level"]["gte"]
                if "timestamp" in ranges:
                    since = _epoch_ms(ranges["timestamp"]["gte"])
            docs = sorted(
                (
                    (_epoch_ms(a["timestamp"]), a["id"], a)
                    for a in state.alerts
                    if a["rule"]["level"] >= min_level
                    and (
                        keep_tenant is None
                        or a.get("data", {}).get("palisade", {}).get("tenant")
                        in (None, keep_tenant)
                    )
                ),
                key=lambda t: (t[0], t[1]),
            )
            if since is not None:
                docs = [d for d in docs if d[0] >= since]
            if path.endswith("/_count"):
                return self._reply(200, {"count": len(docs)})
            after = body.get("search_after")
            if after:
                docs = [d for d in docs if (d[0], d[1]) > (after[0], after[1])]
            page = docs[: body.get("size", 10)]
            hits = [{"_id": f"doc-{aid}", "_source": a, "sort": [ms, aid]} for ms, aid, a in page]
            return self._reply(200, {"hits": {"total": {"value": len(docs)}, "hits": hits}})

        def _vulnerabilities(
            self,
            path: str,
            query: dict[str, list[str]],
            source: list[dict[str, Any]] | None = None,
            *,
            other_index: bool = False,
        ) -> None:
            expected = base64.b64encode(f"{state.username}:{state.password}".encode()).decode()
            if self.headers.get("Authorization") != f"Basic {expected}":
                return self._reply(401, {"error": "Unauthorized"})
            if "/wazuh-states-vulnerabilities-*" in state.forbidden:
                return self._reply(403, {"error": "no permissions"})
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            state.searches.append(body)
            if self.command == "DELETE":
                for sid in body.get("scroll_id", []):
                    state.scrolls.pop(sid, None)
                    state.scrolls_cleared.append(sid)
                return self._reply(200, {"succeeded": True})
            if path == "/_search/scroll":
                sid = body.get("scroll_id", "")
                if sid not in state.scrolls:
                    return self._reply(404, {"error": {"type": "search_context_missing_exception"}})
                remaining = state.scrolls[sid]
                page_no = int(sid.split("-")[-1]) + 1
                if state.vuln_fail_on_page is not None and page_no == state.vuln_fail_on_page:
                    return self._reply(500, {"error": {"type": "exception", "reason": "boom"}})
                size = state.vuln_page_size or 1000
                page, state.scrolls[sid] = remaining[:size], remaining[size:]
                new_sid = f"{sid.rsplit('-', 1)[0]}-{page_no}"
                state.scrolls[new_sid] = state.scrolls.pop(sid)
                return self._reply(
                    200,
                    {
                        "_scroll_id": new_sid,
                        "timed_out": False,
                        "_shards": {"total": 1, "successful": 1, "failed": 0},
                        "hits": {"total": {"value": -1, "relation": "eq"}, "hits": page},
                    },
                )
            # The first request: allow_no_indices=false makes a missing index a 404.
            if not other_index:
                source = state.vulnerabilities
            if source is None:
                return self._reply(
                    404, {"error": {"type": "index_not_found_exception"}, "status": 404}
                )
            assert "scroll" in query, "the snapshot must be read with a scroll"
            docs = list(source)
            size = state.vuln_page_size or body.get("size", 10)
            sid = f"scroll{len(state.scrolls_cleared) + len(state.scrolls)}-0"
            state.scrolls[sid] = docs[size:]
            return self._reply(
                200,
                {
                    "_scroll_id": sid,
                    "timed_out": False,
                    "_shards": {
                        "total": 1,
                        "successful": 0 if state.vuln_shard_failure else 1,
                        "failed": 1 if state.vuln_shard_failure else 0,
                    },
                    "hits": {"total": {"value": len(docs), "relation": "eq"}, "hits": docs[:size]},
                },
            )

        def do_DELETE(self) -> None:
            path, query = self._record()
            if path == "/_search/scroll":
                return self._vulnerabilities(path, query)
            return self._reply(404)

        def do_POST(self) -> None:
            path, query = self._record()
            if path in ("/wazuh-states-vulnerabilities-*/_search", "/_search/scroll"):
                return self._vulnerabilities(path, query)
            if path.startswith("/palisade-fixture-") and path.endswith("/_search"):
                name = path[1 : -len("/_search")]
                return self._vulnerabilities(
                    path, query, state.vulnerability_indices.get(name), other_index=True
                )
            if path in ("/wazuh-alerts-*/_search", "/wazuh-alerts-*/_count"):
                return self._indexer(path)
            if path != "/security/user/authenticate":
                return self._reply(404)
            if state.role == "indexer":
                return self._reply(400, {"error": f"no handler found for uri [{path}]"})
            time.sleep(state.sign_in_delay)
            expected = base64.b64encode(f"{state.username}:{state.password}".encode()).decode()
            if self.headers.get("Authorization") != f"Basic {expected}":
                return self._reply(401, {"title": "Unauthorized", "error": 401})
            return self._reply(200, {"data": {"token": TOKEN}, "error": 0})

        def do_GET(self) -> None:
            path, query = self._record()
            if not self._bearer_ok():
                return self._reply(401, {"title": "Unauthorized"})
            if path in state.forbidden:
                return self._reply(403, {"title": "Permission Denied"})
            if path == "/":
                return self._reply(
                    200,
                    {
                        "data": {
                            "title": "Wazuh API REST",
                            "api_version": "4.14.11",
                            "hostname": "wazuh.manager",
                        },
                        "error": 0,
                    },
                )
            if path == "/agents/summary/status":
                counts = {"active": 0, "disconnected": 0, "never_connected": 0, "pending": 0}
                for a in state.agents:
                    counts[a["status"]] = counts.get(a["status"], 0) + 1
                counts["total"] = len(state.agents)
                return self._reply(200, {"data": {"connection": counts}, "error": 0})
            if path == "/agents":
                offset = int(query.get("offset", ["0"])[0])
                limit = int(query.get("limit", ["500"])[0])
                page = state.agents[offset : offset + limit]
                return self._reply(
                    200,
                    {
                        "data": {
                            "affected_items": page,
                            "total_affected_items": len(state.agents),
                        },
                        "error": 0,
                    },
                )
            return self._reply(404)

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = False  # request threads are joined on close (see tests/unit/test_probe.py)


@contextmanager
def running_fake_wazuh(*, common_name: str = "wazuh.manager") -> Iterator[FakeWazuh]:
    cert_pem, key_pem, sha256 = self_signed(common_name)
    with tempfile.TemporaryDirectory() as tmp:
        cert_file, key_file = Path(tmp, "cert.pem"), Path(tmp, "key.pem")
        cert_file.write_bytes(cert_pem)
        key_file.write_bytes(key_pem)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        state = FakeWazuh(url="", sha256=sha256)
        httpd = _Server(("127.0.0.1", 0), _handler(state))
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        state.url = f"https://127.0.0.1:{httpd.server_address[1]}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield state
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join()
