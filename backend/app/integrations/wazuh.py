"""The Wazuh server API client (ADR-0009).

Reads only. Palisade Forged signs in with a Wazuh API user that holds Wazuh's built-in
``readonly`` role (``make wazuh`` creates one), asks for a short-lived token, and uses it for:

* ``GET /``                       the API's version and host name (the authenticated health check)
* ``GET /agents/summary/status``  how many agents are active, disconnected, never connected
* ``GET /agents``                 the agent inventory, page by page (becomes Assets)

Every request goes through app.integrations.safe_http.SafeSession: the vetted, pinned address,
and a server whose certificate is verified or pinned (the login is never sent otherwise).
Everything Wazuh returns is treated as untrusted input: parsed defensively, type-checked, and
truncated to the column sizes it is stored in.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

from app.integrations.safe_http import SafeSession, TransportError

PAGE_SIZE = 500
MAX_AGENTS = 20_000  # a single-tenant Wazuh past this is a different deployment conversation
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
AGENT_FIELDS = (
    "id",
    "name",
    "ip",
    "registerIP",
    "status",
    "os.name",
    "os.version",
    "os.platform",
    "version",
    "lastKeepAlive",
    "dateAdd",
    "group",
)
# Wazuh reports the manager's own keep-alive as the end of time.
_NEVER = datetime(9999, 1, 1, tzinfo=UTC)


class WazuhError(TransportError):
    """Wazuh answered, but not as hoped. ``str()`` is safe to show and store."""


class WazuhAuthError(WazuhError):
    pass


@dataclass(frozen=True)
class WazuhInfo:
    version: str
    hostname: str


@dataclass(frozen=True)
class AgentSummary:
    active: int
    disconnected: int
    never_connected: int
    pending: int
    total: int


@dataclass(frozen=True)
class WazuhAgent:
    agent_id: str
    name: str
    ip: str | None
    status: str
    os_name: str | None
    os_version: str | None
    os_platform: str | None
    agent_version: str | None
    groups: tuple[str, ...]
    registered_at: datetime | None
    last_seen_at: datetime | None


def split_login(credential: str) -> tuple[str, str]:
    """A Wazuh login is stored as ``username:password`` (the username cannot hold a colon)."""
    username, sep, password = credential.partition(":")
    if not sep or not username or not password:
        raise ValueError("a Wazuh login is username:password")
    return username, password


def _text(value: object, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str | int | float):
        return None
    text = str(value).strip()
    return text[:limit] or None


def _when(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return None if parsed >= _NEVER else parsed


def _count(value: object) -> int:
    return value if isinstance(value, int) and value >= 0 else 0


def parse_agent(item: object) -> WazuhAgent | None:
    if not isinstance(item, dict):
        return None
    agent_id = _text(item.get("id"), 16)
    name = _text(item.get("name"), 255)
    if agent_id is None or name is None:
        return None
    raw_os = item.get("os")
    os_info: dict[str, Any] = raw_os if isinstance(raw_os, dict) else {}
    groups_raw = item.get("group")
    groups = (
        tuple(g for g in (_text(x, 64) for x in groups_raw[:20]) if g)
        if isinstance(groups_raw, list)
        else ()
    )
    ip = _text(item.get("ip"), 64)
    if ip in (None, "any"):
        ip = _text(item.get("registerIP"), 64)
    if ip == "any":
        ip = None
    return WazuhAgent(
        agent_id=agent_id,
        name=name,
        ip=ip,
        status=(_text(item.get("status"), 32) or "unknown").lower(),
        os_name=_text(os_info.get("name"), 128),
        os_version=_text(os_info.get("version"), 64),
        os_platform=_text(os_info.get("platform"), 64),
        agent_version=_text(item.get("version"), 64),
        groups=groups,
        registered_at=_when(item.get("dateAdd")),
        last_seen_at=_when(item.get("lastKeepAlive")),
    )


class WazuhClient:
    def __init__(self, session: SafeSession, credential: str) -> None:
        self._session = session
        self._username, self._password = split_login(credential)
        self._token: str | None = None

    @property
    def username(self) -> str:
        return self._username

    def _json(self, status: int, body: bytes) -> dict[str, Any]:
        try:
            parsed = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise WazuhError(f"Wazuh answered {status} with something that is not JSON") from None
        if not isinstance(parsed, dict):
            raise WazuhError("Wazuh's answer was not the expected shape")
        return parsed

    def authenticate(self) -> None:
        basic = base64.b64encode(f"{self._username}:{self._password}".encode()).decode()
        response = self._session.request(
            "POST",
            "/security/user/authenticate",
            headers={"Authorization": f"Basic {basic}", "Content-Type": "application/json"},
            max_bytes=64 * 1024,
        )
        if response.status == 401:
            raise WazuhAuthError("Wazuh refused the stored login")
        if response.status in (400, 404, 405):
            # The Wazuh indexer (port 9200) answers the server API's sign-in this way.
            raise WazuhError(
                f"Wazuh sign-in answered {response.status}: this is not the Wazuh server API "
                "(the Wazuh indexer? Register that as the Wazuh indexer tool)"
            )
        if response.status != 200:
            raise WazuhError(f"Wazuh sign-in answered {response.status}")
        data = self._json(response.status, response.body).get("data")
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise WazuhError("Wazuh signed in but returned no token")
        self._token = token

    def _get(self, path: str, **params: object) -> dict[str, Any]:
        if self._token is None:
            self.authenticate()
        query = f"?{urlencode(params)}" if params else ""
        response = self._session.request(
            "GET",
            f"{path}{query}",
            headers={"Authorization": f"Bearer {self._token}"},
            max_bytes=MAX_RESPONSE_BYTES,
        )
        if response.status == 401:
            raise WazuhAuthError("Wazuh refused the session token")
        if response.status == 403:
            raise WazuhError(f"the Wazuh user {self._username!r} may not read {path}")
        if response.status != 200:
            raise WazuhError(f"Wazuh answered {response.status} for {path}")
        body = self._json(response.status, response.body)
        if body.get("error") not in (0, None):
            raise WazuhError(f"Wazuh reported an error for {path}")
        data = body.get("data")
        if not isinstance(data, dict):
            raise WazuhError(f"Wazuh's answer for {path} had no data")
        return data

    def info(self) -> WazuhInfo:
        data = self._get("/")
        return WazuhInfo(
            version=_text(data.get("api_version"), 32) or "unknown",
            hostname=_text(data.get("hostname"), 255) or "unknown",
        )

    def agent_summary(self) -> AgentSummary:
        data = self._get("/agents/summary/status")
        raw = data.get("connection")
        connection: dict[str, Any] = raw if isinstance(raw, dict) else data
        return AgentSummary(
            active=_count(connection.get("active")),
            disconnected=_count(connection.get("disconnected")),
            never_connected=_count(connection.get("never_connected")),
            pending=_count(connection.get("pending")),
            total=_count(connection.get("total")),
        )

    def agents(self) -> list[WazuhAgent]:
        """The whole inventory, paged; raises rather than return a partial list."""
        found: dict[str, WazuhAgent] = {}
        offset = 0
        while True:
            data = self._get(
                "/agents",
                offset=offset,
                limit=PAGE_SIZE,
                sort="+id",
                select=",".join(AGENT_FIELDS),
            )
            items = data.get("affected_items")
            total = data.get("total_affected_items")
            if not isinstance(items, list) or not isinstance(total, int):
                raise WazuhError("Wazuh's agent list was not the expected shape")
            if total > MAX_AGENTS:
                raise WazuhError(f"Wazuh reports {total} agents, more than {MAX_AGENTS} allowed")
            for item in items:
                agent = parse_agent(item)
                if agent is not None:
                    found[agent.agent_id] = agent
            offset += len(items)
            if not items or offset >= total:
                break
        return sorted(found.values(), key=lambda a: a.agent_id)
