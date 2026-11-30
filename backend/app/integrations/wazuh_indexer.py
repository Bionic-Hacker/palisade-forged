"""The Wazuh indexer client: Wazuh's alerts (ADR-0010).

Wazuh's server API reports agents; its alerts live in the Wazuh indexer (OpenSearch), in the
``wazuh-alerts-*`` indices. Palisade Forged reads them there with an indexer user that can do one
thing: read those indices (``make wazuh`` creates the user and its role). Every request goes
through app.integrations.safe_http.SafeSession, so the login is only ever sent to a server whose
certificate is verified or pinned.

Reads are incremental. Alerts are sorted by (timestamp, id) and read after a cursor, the last pair
already stored, so a sync picks up exactly where the previous one stopped, and a page boundary in
the middle of one second loses nothing.

Everything the indexer returns is untrusted input: parsed defensively, type-checked, and
truncated to the column sizes it is stored in.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.integrations.safe_http import SafeSession
from app.integrations.wazuh import WazuhAuthError, WazuhError, split_login

INDEX = "wazuh-alerts-*"
PAGE_SIZE = 500
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
SOURCE_FIELDS = (
    "timestamp",
    "id",
    "rule.id",
    "rule.level",
    "rule.description",
    "rule.groups",
    "rule.mitre.id",
    "rule.mitre.tactic",
    "agent.id",
    "agent.name",
    "agent.ip",
    "location",
    "full_log",
)


@dataclass(frozen=True)
class Cursor:
    """The (timestamp, alert id) of the last alert stored: the next read starts after it."""

    # As the indexer returned it in "sort" (epoch milliseconds for a date field), so it goes
    # back into search_after unchanged.
    timestamp: int | str
    alert_id: str

    def encode(self) -> str:
        return json.dumps([self.timestamp, self.alert_id])

    @staticmethod
    def decode(value: str | None) -> Cursor | None:
        if not value:
            return None
        try:
            timestamp, alert_id = json.loads(value)
        except (ValueError, TypeError):
            return None
        if not isinstance(timestamp, int | str) or isinstance(timestamp, bool):
            return None
        if not isinstance(alert_id, str):
            return None
        return Cursor(timestamp, alert_id)


@dataclass(frozen=True)
class WazuhAlert:
    alert_id: str
    detected_at: datetime
    rule_id: str
    rule_level: int
    title: str
    rule_groups: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    mitre_tactics: tuple[str, ...]
    agent_id: str | None
    agent_name: str | None
    agent_ip: str | None
    location: str | None
    full_log: str | None
    cursor: Cursor


def _text(value: object, limit: int) -> str | None:
    if not isinstance(value, str | int | float) or isinstance(value, bool):
        return None
    text = str(value).strip()
    return text[:limit] or None


def _texts(value: object, limit: int, count: int = 20) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ()
    return tuple(t for t in (_text(v, limit) for v in value[:count]) if t)


def _when(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.replace("Z", "+00:00")
    # Wazuh writes +0000; Python before 3.11 wanted +00:00. Accept both.
    if len(text) > 5 and text[-5] in "+-" and text[-3] != ":":
        text = f"{text[:-2]}:{text[-2:]}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def parse_alert(hit: object) -> WazuhAlert | None:
    if not isinstance(hit, dict):
        return None
    source = hit.get("_source")
    sort = hit.get("sort")
    if not isinstance(source, dict) or not isinstance(sort, list) or len(sort) != 2:
        return None
    rule = _dict(source.get("rule"))
    agent = _dict(source.get("agent"))
    mitre = _dict(rule.get("mitre"))
    alert_id = _text(source.get("id"), 64)
    detected_at = _when(source.get("timestamp"))
    rule_id = _text(rule.get("id"), 16)
    level = rule.get("level")
    title = _text(rule.get("description"), 300)
    if not alert_id or detected_at is None or not rule_id or not title:
        return None
    if not isinstance(level, int) or isinstance(level, bool) or not 0 <= level <= 16:
        return None
    cursor_ts, cursor_id = sort
    if not isinstance(cursor_id, str) or not isinstance(cursor_ts, int | str):
        return None
    return WazuhAlert(
        alert_id=alert_id,
        detected_at=detected_at,
        rule_id=rule_id,
        rule_level=level,
        title=title,
        rule_groups=_texts(rule.get("groups"), 64),
        mitre_techniques=_texts(mitre.get("id"), 16),
        mitre_tactics=_texts(mitre.get("tactic"), 64),
        agent_id=_text(agent.get("id"), 16),
        agent_name=_text(agent.get("name"), 255),
        agent_ip=_text(agent.get("ip"), 64),
        location=_text(source.get("location"), 255),
        full_log=_text(source.get("full_log"), 2000),
        cursor=Cursor(cursor_ts, cursor_id),
    )


class IndexerClient:
    def __init__(self, session: SafeSession, credential: str) -> None:
        self._session = session
        self._username, password = split_login(credential)
        self._auth = "Basic " + base64.b64encode(f"{self._username}:{password}".encode()).decode()

    @property
    def username(self) -> str:
        return self._username

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        response = self._session.request(
            "POST",
            path,
            headers={"Authorization": self._auth, "Content-Type": "application/json"},
            body=json.dumps(body).encode(),
            max_bytes=MAX_RESPONSE_BYTES,
        )
        if response.status == 405 or (
            response.status == 401 and b"authorization token" in response.body.lower()[:400]
        ):
            # The Wazuh server API (port 55000) answers an indexer search this way.
            raise WazuhError(
                "this is not the Wazuh indexer (the Wazuh server API? Register that as the "
                "Wazuh tool)"
            )
        if response.status == 401:
            raise WazuhAuthError("the Wazuh indexer refused the stored login")
        if response.status == 403:
            raise WazuhError(f"the indexer user {self._username!r} may not read {INDEX}")
        if response.status == 404:
            raise WazuhError(f"the Wazuh indexer has no {INDEX} indices yet")
        if response.status != 200:
            raise WazuhError(
                f"the Wazuh indexer answered {response.status}{_reason(response.body)}"
            )
        try:
            parsed = json.loads(response.body)
        except (ValueError, UnicodeDecodeError):
            raise WazuhError("the Wazuh indexer answered with something that is not JSON") from None
        if not isinstance(parsed, dict):
            raise WazuhError("the Wazuh indexer's answer was not the expected shape")
        return parsed

    def count_since(self, since: datetime, *, min_level: int, tenant: str | None = None) -> int:
        body = self._post(f"/{INDEX}/_count", {"query": _query(since, None, min_level, tenant)})
        count = body.get("count")
        if not isinstance(count, int):
            raise WazuhError("the Wazuh indexer's count was not the expected shape")
        return count

    def alerts_after(
        self,
        *,
        since: datetime,
        cursor: Cursor | None,
        min_level: int,
        limit: int,
        tenant: str | None = None,
    ) -> tuple[list[WazuhAlert], Cursor | None]:
        """Up to ``limit`` alerts after the cursor (or since ``since``), oldest first, and the
        cursor to resume from (past every hit read, including any that could not be parsed).

        With ``tenant``, alerts raised from another tenant's Palisade audit trail are left out
        (see ``_query``)."""
        found: list[WazuhAlert] = []
        while len(found) < limit:
            request: dict[str, Any] = {
                "size": min(PAGE_SIZE, limit - len(found)),
                # unmapped_type: an index matching wazuh-alerts-* that has no such field (an
                # empty or foreign one) sorts last instead of failing the whole search.
                "sort": [
                    {"timestamp": {"order": "asc", "unmapped_type": "date"}},
                    {"id": {"order": "asc", "unmapped_type": "keyword"}},
                ],
                "_source": list(SOURCE_FIELDS),
                "query": _query(since, cursor, min_level, tenant),
            }
            if cursor is not None:
                request["search_after"] = [cursor.timestamp, cursor.alert_id]
            body = self._post(f"/{INDEX}/_search", request)
            hits = body.get("hits")
            items = hits.get("hits") if isinstance(hits, dict) else None
            if not isinstance(items, list):
                raise WazuhError("the Wazuh indexer's search result was not the expected shape")
            if not items:
                break
            for item in items:
                alert = parse_alert(item)
                if alert is not None:
                    found.append(alert)
            last_sort = items[-1].get("sort") if isinstance(items[-1], dict) else None
            if not isinstance(last_sort, list) or len(last_sort) != 2:
                raise WazuhError("the Wazuh indexer returned an alert without a sort position")
            # Advance past every hit returned, parsed or not, so a malformed alert cannot stall
            # the sync on the same page forever.
            last_ts, last_id = last_sort
            if not isinstance(last_ts, int | str) or not isinstance(last_id, str):
                raise WazuhError("the Wazuh indexer returned an unexpected sort position")
            cursor = Cursor(last_ts, last_id)
            if len(items) < request["size"]:
                break
        return found, cursor


def _reason(body: bytes) -> str:
    """OpenSearch's own explanation of a refused request, short and printable, if it gave one."""
    try:
        error = json.loads(body).get("error")
    except (ValueError, UnicodeDecodeError, AttributeError):
        return ""
    if not isinstance(error, dict):
        return ""
    causes = error.get("root_cause")
    first = (
        causes[0] if isinstance(causes, list) and causes and isinstance(causes[0], dict) else error
    )
    kind, reason = first.get("type"), first.get("reason")
    text = ": ".join(str(x) for x in (kind, reason) if isinstance(x, str) and x)
    printable = "".join(c for c in text if c.isprintable())[:150]
    return f" ({printable})" if printable else ""


# Where a Palisade audit event's tenant lands once Wazuh's JSON decoder has read it.
PALISADE_TENANT_FIELD = "data.palisade.tenant"


def _query(
    since: datetime, cursor: Cursor | None, min_level: int, tenant: str | None = None
) -> dict[str, Any]:
    filters: list[dict[str, Any]] = [{"range": {"rule.level": {"gte": min_level}}}]
    if cursor is None:
        # Whole seconds, Z suffix: the plainest form every date format accepts.
        stamp = since.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        filters.append({"range": {"timestamp": {"gte": stamp}}})
    query: dict[str, Any] = {"filter": filters}
    if tenant is not None:
        # One Wazuh can watch the audit trail of every tenant on this deployment. An alert raised
        # from a Palisade audit event belongs to the tenant it names: leave out the others', so
        # one tenant's accounts and addresses never show up in another tenant's Detections.
        # Alerts that name no Palisade tenant (agents, the manager) are kept.
        query["must_not"] = [
            {
                "bool": {
                    "filter": [{"exists": {"field": PALISADE_TENANT_FIELD}}],
                    "must_not": [{"term": {PALISADE_TENANT_FIELD: tenant}}],
                }
            }
        ]
    return {"bool": query}
