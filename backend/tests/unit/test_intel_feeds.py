"""Reading CISA KEV, CISA Vulnrichment and FIRST EPSS strictly (ADR-0013)."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from app.intel import feeds
from app.intel.feeds import (
    EPSS_CVE_PARAM_MAX,
    FeedError,
    NotFound,
    parse_epss,
    parse_kev,
    parse_vulnrichment,
    read_epss,
    read_kev,
    read_ssvc,
    vulnrichment_url,
)

DATA = Path(__file__).parent.parent / "data" / "intel"
KEV = (DATA / "kev-sample.json").read_bytes()


def test_the_real_kev_catalog_is_read() -> None:
    catalog = parse_kev(KEV, "www.cisa.gov")
    assert catalog.version == "2026.11.27"
    log4shell = catalog.entries["CVE-2021-44228"]
    assert log4shell.date_added == date(2021, 12, 10)
    assert log4shell.due_date == date(2021, 12, 24)
    assert log4shell.ransomware is True
    assert log4shell.forensic_triage is False
    assert log4shell.name == "Apache Log4j2 Remote Code Execution Vulnerability"
    assert catalog.entries["CVE-2026-136716"].forensic_triage is True
    assert catalog.entries["CVE-2026-120705"].ransomware is False


def test_a_truncated_or_foreign_catalog_is_refused() -> None:
    doc = json.loads(KEV)
    doc["vulnerabilities"].pop()
    with pytest.raises(FeedError, match="says 3 entries but holds 2"):
        parse_kev(json.dumps(doc).encode(), "x")
    with pytest.raises(FeedError, match="not in CISA's format"):
        parse_kev(b'{"vulnerabilities": []}', "x")
    with pytest.raises(FeedError, match="not JSON"):
        parse_kev(b"<html>blocked</html>", "x")


def test_a_catalog_that_is_mostly_unreadable_is_refused() -> None:
    doc = json.loads(KEV)
    doc["vulnerabilities"][0]["cveID"] = "not a cve"
    with pytest.raises(FeedError, match="only 2 of 3"):
        parse_kev(json.dumps(doc).encode(), "x")


def test_kev_falls_back_to_cisas_github_mirror() -> None:
    asked: list[str] = []

    def get(url: str, max_bytes: int) -> bytes:
        asked.append(url)
        if "cisa.gov" in url:
            raise FeedError("www.cisa.gov answered 403")
        return KEV

    catalog = read_kev(get)
    assert catalog.source == "raw.githubusercontent.com"
    assert [u.split("/")[2] for u in asked] == ["www.cisa.gov", "raw.githubusercontent.com"]


def test_kev_says_why_when_both_sources_fail() -> None:
    def get(url: str, max_bytes: int) -> bytes:
        raise FeedError(f"{url.split('/')[2]} timed out")

    with pytest.raises(FeedError, match=r"www.cisa.gov timed out; raw.githubusercontent.com"):
        read_kev(get)


@pytest.mark.parametrize(
    ("cve", "path"),
    [
        ("CVE-2021-44228", "2021/44xxx/CVE-2021-44228.json"),
        ("CVE-2023-0286", "2023/0xxx/CVE-2023-0286.json"),
        ("CVE-2026-120705", "2026/120xxx/CVE-2026-120705.json"),
    ],
)
def test_vulnrichment_paths(cve: str, path: str) -> None:
    assert vulnrichment_url(cve).endswith("/develop/" + path)


@pytest.mark.parametrize("bad", ["CVE-2021-44228/../x", "cve-2021-44228", "CVE-21-1", ""])
def test_only_cve_identifiers_reach_a_url(bad: str) -> None:
    with pytest.raises(FeedError):
        vulnrichment_url(bad)


def test_cisas_ssvc_decision_points_are_read() -> None:
    body = (DATA / "vulnrichment-CVE-2021-44228.json").read_bytes()
    ssvc = parse_vulnrichment(body, "CVE-2021-44228")
    assert ssvc is not None
    assert (ssvc.exploitation, ssvc.automatable, ssvc.technical_impact) == ("active", True, "total")
    body = (DATA / "vulnrichment-CVE-2024-6387.json").read_bytes()
    ssvc = parse_vulnrichment(body, "CVE-2024-6387")
    assert ssvc is not None
    assert (ssvc.exploitation, ssvc.automatable, ssvc.technical_impact) == ("poc", False, "total")


def test_a_record_for_another_cve_or_without_ssvc_gives_nothing() -> None:
    body = (DATA / "vulnrichment-CVE-2021-44228.json").read_bytes()
    assert parse_vulnrichment(body, "CVE-2024-6387") is None
    assert parse_vulnrichment(b'{"containers": {"cna": {}}}', "CVE-2024-6387") is None


def test_a_cve_cisa_has_not_enriched_is_not_an_error() -> None:
    def get(url: str, max_bytes: int) -> bytes:
        raise NotFound("raw.githubusercontent.com: not found")

    assert read_ssvc("CVE-2099-90001", get) is None


def _epss_answer(rows: list[tuple[str, str, str]]) -> bytes:
    # FIRST's documented shape; the values here are invented for the test.
    return json.dumps(
        {
            "status": "OK",
            "status-code": 200,
            "version": "1.0",
            "access": "public",
            "total": len(rows),
            "offset": 0,
            "limit": 100,
            "data": [
                {"cve": c, "epss": e, "percentile": p, "date": "2026-11-30"} for c, e, p in rows
            ],
        }
    ).encode()


def test_epss_strings_are_read_as_numbers() -> None:
    scores = parse_epss(_epss_answer([("CVE-2021-44228", "0.944000000", "0.999000000")]))
    assert scores["CVE-2021-44228"].score == pytest.approx(0.944)
    assert scores["CVE-2021-44228"].percentile == pytest.approx(0.999)
    assert scores["CVE-2021-44228"].on == date(2026, 11, 30)


def test_epss_values_out_of_range_are_dropped() -> None:
    scores = parse_epss(
        _epss_answer([("CVE-2021-44228", "1.5", "0.9"), ("CVE-2024-6387", "x", "0.1")])
    )
    assert scores == {}
    with pytest.raises(FeedError, match="FIRST's format"):
        parse_epss(b'{"status": "ERROR"}')


def test_epss_is_asked_in_batches_within_firsts_parameter_limit() -> None:
    cves = [f"CVE-2026-{n:06d}" for n in range(400)]
    urls: list[str] = []

    def get(url: str, max_bytes: int) -> bytes:
        urls.append(url)
        asked = url.split("cve=")[1].split("&")[0].split(",")
        return _epss_answer([(c, "0.1", "0.5") for c in asked])

    scores = read_epss([*cves, "not-a-cve"], get)
    assert len(scores) == 400
    assert len(urls) > 1
    for url in urls:
        assert len(url.split("cve=")[1].split("&")[0]) <= EPSS_CVE_PARAM_MAX
        assert url.startswith("https://api.first.org/data/v1/epss?cve=CVE-")


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/known_exploited_vulnerabilities.json",
        "http://www.cisa.gov/x.json",
        "https://169.254.169.254/latest/meta-data",
    ],
)
def test_fetch_connects_only_to_the_intelligence_sources(url: str) -> None:
    with pytest.raises(FeedError, match="not an intelligence source"):
        feeds.fetch(url, 1024)
