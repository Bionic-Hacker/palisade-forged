"""The Wazuh indexer client: Wazuh's alerts (ADR-0010) and vulnerabilities (ADR-0012).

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
import contextlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.integrations.safe_http import SafeSession, TransportError
from app.integrations.wazuh import WazuhAuthError, WazuhError, split_login

INDEX = "wazuh-alerts-*"
# Wazuh 4.8 and later keep the current vulnerability state of every agent here (ADR-0012).
VULN_INDEX = "wazuh-states-vulnerabilities-*"
# The indices an integration may read vulnerabilities from instead: Wazuh's own, or a fixture
# index a test writes (palisade-fixture-*), never anything else. One name or one trailing
# wildcard: no commas (several indices), no slashes or query characters (another endpoint), no
# leading underscore (_all, system APIs). The read-only indexer role grants search on exactly
# these two patterns (scripts/wazuh.sh), so a wrong name is refused by the indexer as well.
VULN_INDEX_PATTERN = re.compile(
    r"^(?:wazuh-states-vulnerabilities-|palisade-fixture-)(?:\*|[a-z0-9][a-z0-9._-]{0,79}\*?)$"
)
VULN_PAGE_SIZE = 1000
SCROLL_KEEP_ALIVE = "2m"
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


VULN_SOURCE_FIELDS = (
    "agent.id",
    "agent.name",
    "package.name",
    "package.version",
    "package.architecture",
    "package.path",
    "vulnerability.id",
    "vulnerability.severity",
    "vulnerability.score.base",
    "vulnerability.score.version",
    "vulnerability.under_evaluation",
    "vulnerability.category",
    "vulnerability.scanner.condition",
    "vulnerability.description",
    "vulnerability.reference",
    "vulnerability.published_at",
    "vulnerability.detected_at",
)


class IndexMissingError(WazuhError):
    """No index matches the pattern (yet)."""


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


@dataclass(frozen=True)
class WazuhVulnerability:
    finding_id: str  # the indexer document ID: agent, package and CVE together
    cve: str
    severity: str | None  # critical, high, medium, low; None while unscored
    score: float | None
    score_version: str | None
    under_evaluation: bool
    category: str | None
    package_name: str
    package_version: str | None
    package_arch: str | None
    package_path: str | None
    condition: str | None
    fixed_version: str | None
    title: str | None
    reference: str | None
    published_at: datetime | None
    detected_at: datetime | None
    agent_id: str | None
    agent_name: str | None


@dataclass(frozen=True)
class VulnerabilitySnapshot:
    findings: list[WazuhVulnerability]
    seen: frozenset[str]  # every document identifier read, parsed or not
    complete: bool
    reason: str | None = None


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


SEVERITIES = {"critical", "high", "medium", "low"}
# "Package less than 3.0.13": 3.0.13 is the first fixed version. "Package less than or equal to
# 3.0.12" names the last vulnerable one, so no fixed version is known from it.
_LESS_THAN = re.compile(r"^Package less than (?!or equal to )(\S{1,128})$")


def parse_vulnerability(hit: object) -> WazuhVulnerability | None:
    if not isinstance(hit, dict):
        return None
    finding_id = _text(hit.get("_id"), 256)
    source = hit.get("_source")
    if not finding_id or not isinstance(source, dict):
        return None
    vuln = _dict(source.get("vulnerability"))
    package = _dict(source.get("package"))
    agent = _dict(source.get("agent"))
    score_block = _dict(vuln.get("score"))
    cve = _text(vuln.get("id"), 32)
    package_name = _text(package.get("name"), 255)
    if not cve or not package_name:
        return None
    severity = (_text(vuln.get("severity"), 16) or "").lower()
    score = score_block.get("base")
    if isinstance(score, bool) or not isinstance(score, int | float) or not 0 <= score <= 10:
        score = None  # Wazuh writes -1 when it has no score
    condition = _text(_dict(vuln.get("scanner")).get("condition"), 200)
    fixed = _LESS_THAN.match(condition) if condition else None
    under_evaluation = vuln.get("under_evaluation")
    return WazuhVulnerability(
        finding_id=finding_id,
        cve=cve,
        severity=severity if severity in SEVERITIES else None,
        score=float(score) if score is not None else None,
        score_version=_text(score_block.get("version"), 16) if score is not None else None,
        under_evaluation=under_evaluation is True,
        category=_text(vuln.get("category"), 32),
        package_name=package_name,
        package_version=_text(package.get("version"), 128),
        package_arch=_text(package.get("architecture"), 32),
        package_path=_text(package.get("path"), 500),
        condition=condition,
        fixed_version=fixed.group(1) if fixed else None,
        title=_text(vuln.get("description"), 2000),
        reference=_text(vuln.get("reference"), 1000),
        published_at=_when(vuln.get("published_at")),
        detected_at=_when(vuln.get("detected_at")),
        agent_id=_text(agent.get("id"), 16),
        agent_name=_text(agent.get("name"), 255),
    )


def _total_hits(body: dict[str, Any]) -> int | None:
    hits = body.get("hits")
    total = hits.get("total") if isinstance(hits, dict) else None
    if isinstance(total, dict) and total.get("relation", "eq") == "eq":
        total = total.get("value")
    return total if isinstance(total, int) and not isinstance(total, bool) else None


def _partial(body: dict[str, Any]) -> str | None:
    """Why a search answer covers less than the whole index, if it does."""
    if body.get("timed_out") is True:
        return "the Wazuh indexer timed out part-way through the read"
    shards = body.get("_shards")
    if isinstance(shards, dict) and isinstance(shards.get("failed"), int) and shards["failed"]:
        return f"{shards['failed']} index shards failed to answer"
    return None


class IndexerClient:
    def __init__(self, session: SafeSession, credential: str) -> None:
        self._session = session
        self._username, password = split_login(credential)
        self._auth = "Basic " + base64.b64encode(f"{self._username}:{password}".encode()).decode()

    @property
    def username(self) -> str:
        return self._username

    def _post(
        self, path: str, body: dict[str, Any], *, index: str = INDEX, method: str = "POST"
    ) -> dict[str, Any]:
        response = self._session.request(
            method,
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
            raise WazuhError(f"the indexer user {self._username!r} may not read {index}")
        if response.status == 404:
            raise IndexMissingError(f"the Wazuh indexer has no {index} indices yet")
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

    def vulnerability_snapshot(
        self, *, limit: int, index: str = VULN_INDEX
    ) -> VulnerabilitySnapshot:
        """Every finding in Wazuh's vulnerability state index (or ``index``, one that matches
        ``VULN_INDEX_PATTERN``), read as one consistent snapshot.

        A scroll fixes the view at the first request, so findings written or removed during the
        read are neither skipped nor counted twice, and it has no 10,000-document window. The
        snapshot says whether it is complete: a missing index, a failed shard, a timeout, a
        short read or more than ``limit`` findings all make it incomplete, and an incomplete
        snapshot never resolves anything (ADR-0012). ``seen`` holds the identifier of every
        document read, parsed or not, so a finding that stops parsing is never taken for fixed.
        """
        if not VULN_INDEX_PATTERN.fullmatch(index):
            raise WazuhError(f"{index!r} is not a vulnerability index Palisade may read")
        found: list[WazuhVulnerability] = []
        seen: set[str] = set()
        try:
            body = self._post(
                f"/{index}/_search?scroll={SCROLL_KEEP_ALIVE}&allow_no_indices=false",
                {
                    "size": VULN_PAGE_SIZE,
                    "sort": ["_doc"],
                    "track_total_hits": True,
                    "_source": list(VULN_SOURCE_FIELDS),
                    "query": {"match_all": {}},
                },
                index=index,
            )
        except IndexMissingError:
            return VulnerabilitySnapshot(
                [],
                frozenset(),
                complete=False,
                reason=(
                    "Wazuh has not written vulnerability data yet"
                    if index == VULN_INDEX
                    else f"no index matches {index}"
                ),
            )
        scroll_id = body.get("_scroll_id")
        total = _total_hits(body)

        def incomplete(reason: str) -> VulnerabilitySnapshot:
            return VulnerabilitySnapshot(found, frozenset(seen), complete=False, reason=reason)

        try:
            while True:
                problem = _partial(body)
                if problem:
                    return incomplete(problem)
                hits = body.get("hits")
                items = hits.get("hits") if isinstance(hits, dict) else None
                if not isinstance(items, list):
                    raise WazuhError("the Wazuh indexer's search result was not the expected shape")
                if not items:
                    break
                for item in items:
                    ref = item.get("_id") if isinstance(item, dict) else None
                    if isinstance(ref, str) and ref:
                        seen.add(ref[:256])
                    finding = parse_vulnerability(item)
                    if finding is not None:
                        found.append(finding)
                if len(seen) > limit:
                    return incomplete(f"more than {limit} findings; the rest wait for a later run")
                if not isinstance(scroll_id, str):
                    raise WazuhError("the Wazuh indexer did not return a scroll position")
                body = self._post(
                    "/_search/scroll",
                    {"scroll": SCROLL_KEEP_ALIVE, "scroll_id": scroll_id},
                    index=index,
                )
                scroll_id = body.get("_scroll_id", scroll_id)
        finally:
            if isinstance(scroll_id, str):
                self._clear_scroll(scroll_id, index)
        if total is None:
            return incomplete("the Wazuh indexer did not say how many findings exist")
        if len(seen) != total:
            return incomplete(f"read {len(seen)} of {total} findings")
        skipped = len(seen) - len(found)
        reason = (
            f"{skipped} findings could not be read and were left as they were" if skipped else None
        )
        return VulnerabilitySnapshot(found, frozenset(seen), complete=True, reason=reason)

    def _clear_scroll(self, scroll_id: str, index: str) -> None:
        # Best effort: an uncleared scroll expires on its own after SCROLL_KEEP_ALIVE.
        with contextlib.suppress(WazuhError, TransportError):
            self._post("/_search/scroll", {"scroll_id": [scroll_id]}, index=index, method="DELETE")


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
