"""Reading CISA's and FIRST's public feeds about CVEs (ADR-0013).

Three sources, each read over HTTPS from a fixed address, with the system's certificate
authorities (never a pin, never verification off), through app.integrations.safe_http's vetted
connection (private, loopback, link-local and metadata addresses are refused), with a size cap:

* CISA's Known Exploited Vulnerabilities catalog, from cisa.gov, or, if that fails, CISA's own
  mirror of it on GitHub (cisagov/kev-data, kept in sync within minutes, CC0);
* CISA Vulnrichment (cisagov/vulnrichment on GitHub): per CVE, the SSVC decision points CISA
  assigns, of which BOD 26-04 uses Automatable and Technical Impact;
* FIRST's EPSS API: the probability of exploitation in the next 30 days.

Nothing in a request comes from a tenant except CVE identifiers, which must match the CVE format.
What comes back is parsed strictly; anything malformed is an error, never a guess.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import date
from typing import Any
from urllib.parse import urlsplit

from app.integrations.probe import parse_target
from app.integrations.safe_http import SafeSession, Tls, TransportError

KEV_SOURCES = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
VULNRICHMENT_BASE = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
EPSS_URL = "https://api.first.org/data/v1/epss"
# The only hosts this module ever connects to.
HOSTS = frozenset({"www.cisa.gov", "raw.githubusercontent.com", "api.first.org"})

KEV_MAX_BYTES = 16 * 1024 * 1024  # the catalog is about 2 MB today
RECORD_MAX_BYTES = 2 * 1024 * 1024  # one Vulnrichment record
EPSS_MAX_BYTES = 1024 * 1024
EPSS_CVE_PARAM_MAX = 2000  # FIRST: "The maximum size accepted for this parameter is 2000"
TIMEOUT_SECONDS = 20.0

CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


class FeedError(Exception):
    """A feed could not be read, or what it returned was not what it should be."""


class NotFound(FeedError):  # noqa: N818 - a normal answer for a CVE CISA has not enriched
    pass


# A fetch takes an https URL on one of HOSTS and returns the body of a 200 answer, raising
# NotFound on 404 and FeedError otherwise. Tests pass their own.
Fetch = Callable[[str, int], bytes]


def fetch(url: str, max_bytes: int) -> bytes:
    """GET ``url`` (one of HOSTS) with full certificate verification."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        raise FeedError(f"not an intelligence source: {parts.hostname}")
    target = parse_target(f"https://{parts.hostname}", allow_http=False, default_port=443)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    try:
        with SafeSession(
            target,
            tls=Tls(verify=True, pin_sha256=None),
            timeout_seconds=TIMEOUT_SECONDS,
            allow_loopback=False,
        ) as session:
            response = session.request(
                "GET", path, headers={"Accept": "application/json"}, max_bytes=max_bytes
            )
    except TransportError as exc:
        raise FeedError(f"{parts.hostname}: {exc}") from None
    except ValueError as exc:  # UnsafeTargetError: the name resolved somewhere it must not
        raise FeedError(f"{parts.hostname}: {exc}") from None
    if response.status == 404:
        raise NotFound(f"{parts.hostname}: not found")
    if response.status != 200:
        raise FeedError(f"{parts.hostname} answered {response.status}")
    return response.body


def _json(body: bytes, what: str) -> Any:
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise FeedError(f"{what} is not JSON") from None


def _date(value: object) -> date | None:
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


# --- CISA KEV ------------------------------------------------------------------------------


@dataclass(frozen=True)
class KevEntry:
    date_added: date
    due_date: date | None
    ransomware: bool | None  # "Known" / "Unknown"
    forensic_triage: bool | None  # CISA's own flag, "Yes" / "No"
    name: str | None


@dataclass(frozen=True)
class KevCatalog:
    version: str
    entries: dict[str, KevEntry]
    source: str


def _yes(value: object, yes: str, no: str) -> bool | None:
    return True if value == yes else False if value == no else None


def parse_kev(body: bytes, source: str) -> KevCatalog:
    doc = _json(body, "the KEV catalog")
    items = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    version = doc.get("catalogVersion") if isinstance(doc, dict) else None
    count = doc.get("count") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not isinstance(version, str) or not isinstance(count, int):
        raise FeedError("the KEV catalog is not in CISA's format")
    if count != len(items):
        raise FeedError(f"the KEV catalog says {count} entries but holds {len(items)}")
    entries: dict[str, KevEntry] = {}
    for item in items:
        cve = item.get("cveID") if isinstance(item, dict) else None
        added = _date(item.get("dateAdded")) if isinstance(item, dict) else None
        if not isinstance(cve, str) or not CVE.fullmatch(cve) or added is None:
            continue
        name = item.get("vulnerabilityName")
        entries[cve] = KevEntry(
            date_added=added,
            due_date=_date(item.get("dueDate")),
            ransomware=_yes(item.get("knownRansomwareCampaignUse"), "Known", "Unknown"),
            forensic_triage=_yes(item.get("forensicTriage"), "Yes", "No"),
            name=name[:300] if isinstance(name, str) else None,
        )
    # A few odd entries are tolerated; a catalog that is mostly unreadable is not.
    if len(entries) < len(items) * 0.99:
        raise FeedError(f"only {len(entries)} of {len(items)} KEV entries could be read")
    return KevCatalog(version=version[:64], entries=entries, source=source)


def read_kev(get: Fetch = fetch) -> KevCatalog:
    """The catalog from cisa.gov, or CISA's GitHub mirror if cisa.gov cannot be read."""
    problems = []
    for url in KEV_SOURCES:
        try:
            return parse_kev(get(url, KEV_MAX_BYTES), urlsplit(url).hostname or url)
        except FeedError as exc:
            problems.append(str(exc))
    raise FeedError("; ".join(problems))


# --- CISA Vulnrichment (SSVC) --------------------------------------------------------------


@dataclass(frozen=True)
class Ssvc:
    exploitation: str | None  # none, poc, active
    automatable: bool | None
    technical_impact: str | None  # partial, total


def vulnrichment_url(cve: str) -> str:
    if not CVE.fullmatch(cve):
        raise FeedError(f"not a CVE identifier: {cve!r}")
    _, year, number = cve.split("-")
    return f"{VULNRICHMENT_BASE}/{year}/{int(number) // 1000}xxx/{cve}.json"


def parse_vulnrichment(body: bytes, cve: str) -> Ssvc | None:
    """CISA's SSVC decision points for ``cve``, or None if CISA has not assigned any."""
    doc = _json(body, f"the Vulnrichment record for {cve}")
    containers = doc.get("containers") if isinstance(doc, dict) else None
    adps = containers.get("adp") if isinstance(containers, dict) else None
    if not isinstance(adps, list):
        return None
    for adp in adps:
        metrics = adp.get("metrics") if isinstance(adp, dict) else None
        for metric in metrics if isinstance(metrics, list) else []:
            other = metric.get("other") if isinstance(metric, dict) else None
            if not isinstance(other, dict) or other.get("type") != "ssvc":
                continue
            content = other.get("content")
            if not isinstance(content, dict) or content.get("id") != cve:
                continue
            options: dict[str, object] = {}
            for option in content.get("options") or []:
                if isinstance(option, dict):
                    options.update(option)
            exploitation = options.get("Exploitation")
            impact = options.get("Technical Impact")
            return Ssvc(
                exploitation=exploitation if exploitation in ("none", "poc", "active") else None,
                automatable=_yes(options.get("Automatable"), "yes", "no"),
                technical_impact=impact if impact in ("partial", "total") else None,
            )
    return None


def read_ssvc(cve: str, get: Fetch = fetch) -> Ssvc | None:
    try:
        return parse_vulnrichment(get(vulnrichment_url(cve), RECORD_MAX_BYTES), cve)
    except NotFound:
        return None


# --- FIRST EPSS ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Epss:
    score: float
    percentile: float
    on: date


def _batches(cves: Iterable[str]) -> Iterator[list[str]]:
    batch: list[str] = []
    size = 0
    for cve in cves:
        if not CVE.fullmatch(cve):
            continue
        if batch and size + 1 + len(cve) > EPSS_CVE_PARAM_MAX:
            yield batch
            batch, size = [], 0
        size += len(cve) + (1 if batch else 0)
        batch.append(cve)
    if batch:
        yield batch


def _unit(value: object) -> float | None:
    try:
        number = float(value)  # type: ignore[arg-type]  # FIRST sends strings: "0.972240000"
    except (TypeError, ValueError):
        return None
    return number if 0.0 <= number <= 1.0 else None


def parse_epss(body: bytes) -> dict[str, Epss]:
    doc = _json(body, "the EPSS answer")
    data = doc.get("data") if isinstance(doc, dict) else None
    if not isinstance(doc, dict) or doc.get("status") != "OK" or not isinstance(data, list):
        raise FeedError("the EPSS answer is not in FIRST's format")
    scores: dict[str, Epss] = {}
    for row in data:
        if not isinstance(row, dict):
            continue
        cve = row.get("cve")
        score, pct, on = (
            _unit(row.get("epss")),
            _unit(row.get("percentile")),
            _date(row.get("date")),
        )
        if not isinstance(cve, str) or not CVE.fullmatch(cve):
            continue
        if score is not None and pct is not None and on is not None:
            scores[cve] = Epss(score=score, percentile=pct, on=on)
    return scores


def read_epss(cves: Iterable[str], get: Fetch = fetch) -> dict[str, Epss]:
    """EPSS for each CVE FIRST scores (a CVE it does not score is simply absent)."""
    scores: dict[str, Epss] = {}
    for batch in _batches(sorted(set(cves))):
        # limit: FIRST pages its answers; one page holds the whole batch.
        url = f"{EPSS_URL}?cve={','.join(batch)}&limit={len(batch)}"
        scores.update(parse_epss(get(url, EPSS_MAX_BYTES)))
    return scores
