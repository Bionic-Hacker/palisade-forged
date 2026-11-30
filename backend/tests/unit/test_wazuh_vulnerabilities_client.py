"""Reading Wazuh's vulnerability state index as one complete snapshot, or saying why not
(ADR-0012)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from app.integrations.probe import parse_target
from app.integrations.safe_http import SafeSession, Tls
from app.integrations.wazuh import WazuhError
from app.integrations.wazuh_indexer import VULN_INDEX_PATTERN, IndexerClient, parse_vulnerability
from tests.fake_wazuh import FakeWazuh, running_fake_wazuh, vuln

NET = {"timeout_seconds": 3.0, "allow_loopback": True}


@pytest.fixture
def indexer() -> Iterator[FakeWazuh]:
    with running_fake_wazuh(common_name="wazuh.indexer") as server:
        server.vulnerabilities = [
            vuln("001", f"CVE-2024-{n:04d}", package=f"pkg{n}") for n in range(1, 6)
        ]
        server.vuln_page_size = 2  # five findings over three pages
        yield server


@pytest.fixture
def client(indexer: FakeWazuh) -> Iterator[IndexerClient]:
    target = parse_target(indexer.url, allow_http=False, default_port=9200)
    with SafeSession(target, tls=Tls(verify=False, pin_sha256=indexer.sha256), **NET) as session:
        yield IndexerClient(session, indexer.login)


def test_a_document_is_parsed_into_a_finding() -> None:
    doc = vuln("001", "CVE-2023-0286", package="openssl", version="3.0.7", arch="i686")
    f = parse_vulnerability(doc)
    assert f is not None
    assert (f.finding_id, f.cve, f.package_name, f.package_version, f.package_arch) == (
        doc["_id"],
        "CVE-2023-0286",
        "openssl",
        "3.0.7",
        "i686",
    )
    assert (f.severity, f.score, f.score_version) == ("high", 7.5, "3.1")
    assert f.fixed_version == "3.0.8-1.amzn2023"  # "Package less than X": X fixes it
    assert f.agent_id == "001"
    assert f.agent_name == "dc01.corp.example"
    assert f.detected_at is not None
    assert f.published_at is not None


def test_the_same_cve_on_two_architectures_is_two_findings() -> None:
    a = parse_vulnerability(vuln("001", "CVE-2023-0286", arch="x86_64"))
    b = parse_vulnerability(vuln("001", "CVE-2023-0286", arch="i686"))
    assert a is not None
    assert b is not None
    assert a.finding_id != b.finding_id


def test_unscored_and_unclear_values_are_kept_as_unknown() -> None:
    doc = vuln("001", "CVE-2026-0001", severity="-", score=-1, condition="Package default status")
    doc["_source"]["vulnerability"]["under_evaluation"] = True
    f = parse_vulnerability(doc)
    assert f is not None
    assert (f.severity, f.score, f.score_version, f.under_evaluation) == (None, None, None, True)
    assert f.fixed_version is None
    # "less than or equal to X" names the last vulnerable version, not a fix.
    f2 = parse_vulnerability(vuln("001", "CVE-1", condition="Package less than or equal to 2.1"))
    assert f2 is not None
    assert f2.fixed_version is None


def test_a_document_without_a_cve_or_package_is_not_a_finding() -> None:
    doc = vuln("001", "CVE-1")
    del doc["_source"]["package"]["name"]
    assert parse_vulnerability(doc) is None
    assert parse_vulnerability({"_id": "x", "_source": "nonsense"}) is None
    assert parse_vulnerability("nonsense") is None


def test_a_snapshot_reads_every_page_and_releases_the_scroll(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    snapshot = client.vulnerability_snapshot(limit=1000)
    assert snapshot.complete
    assert snapshot.reason is None
    assert sorted(f.cve for f in snapshot.findings) == [f"CVE-2024-{n:04d}" for n in range(1, 6)]
    assert snapshot.seen == {d["_id"] for d in indexer.vulnerabilities or []}
    assert indexer.scrolls_cleared, "the scroll was not released"
    first = indexer.searches[0]
    assert first["sort"] == ["_doc"]
    assert first["track_total_hits"] is True


def test_a_missing_index_is_an_incomplete_snapshot(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    indexer.vulnerabilities = None
    snapshot = client.vulnerability_snapshot(limit=1000)
    assert not snapshot.complete
    assert snapshot.findings == []
    assert snapshot.reason == "Wazuh has not written vulnerability data yet"


def test_an_empty_index_is_a_complete_snapshot(indexer: FakeWazuh, client: IndexerClient) -> None:
    indexer.vulnerabilities = []
    snapshot = client.vulnerability_snapshot(limit=1000)
    assert snapshot.complete
    assert snapshot.findings == []


def test_a_failed_shard_is_an_incomplete_snapshot(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    indexer.vuln_shard_failure = True
    snapshot = client.vulnerability_snapshot(limit=1000)
    assert not snapshot.complete
    assert "shard" in (snapshot.reason or "")


def test_a_page_that_fails_mid_read_raises_and_releases_the_scroll(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    indexer.vuln_fail_on_page = 1
    with pytest.raises(WazuhError, match="answered 500"):
        client.vulnerability_snapshot(limit=1000)
    assert indexer.scrolls_cleared


def test_more_findings_than_the_limit_is_an_incomplete_snapshot(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    snapshot = client.vulnerability_snapshot(limit=3)
    assert not snapshot.complete
    assert "more than 3" in (snapshot.reason or "")


def test_an_unreadable_document_still_counts_as_seen(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    broken = vuln("001", "CVE-2024-9999")
    broken["_source"]["vulnerability"].pop("id")
    indexer.vulnerabilities = [*(indexer.vulnerabilities or []), broken]
    snapshot = client.vulnerability_snapshot(limit=1000)
    assert snapshot.complete
    assert broken["_id"] in snapshot.seen
    assert len(snapshot.findings) == 5
    assert "1 findings could not be read" in (snapshot.reason or "")


def test_a_user_without_read_access_is_told_so(indexer: FakeWazuh, client: IndexerClient) -> None:
    indexer.forbidden.add("/wazuh-states-vulnerabilities-*")
    with pytest.raises(WazuhError, match="may not read wazuh-states-vulnerabilities"):
        client.vulnerability_snapshot(limit=1000)


@pytest.mark.parametrize(
    "name",
    [
        "wazuh-states-vulnerabilities-*",
        "wazuh-states-vulnerabilities-wazuh.manager",
        "palisade-fixture-*",
        "palisade-fixture-vulnerabilities-smoke-1a2b3c",
        "palisade-fixture-run_7*",
    ],
)
def test_allowed_vulnerability_indices(name: str) -> None:
    assert VULN_INDEX_PATTERN.fullmatch(name)


@pytest.mark.parametrize(
    "name",
    [
        "wazuh-alerts-*",  # not vulnerability state
        "wazuh-states-vulnerabilities-",  # the prefix alone
        "palisade-fixture-a,wazuh-alerts-*",  # several indices
        "palisade-fixture-a/_doc/1",  # another endpoint
        "palisade-fixture-a?pretty",  # a query string
        "palisade-fixture-*a",  # a wildcard that is not the last character
        "palisade-fixture-A",  # upper case
        "_all",
        ".opendistro_security",
        "palisade-fixture-" + "a" * 81,  # too long
        "palisade-fixture-a\n",  # a trailing newline ($ alone would allow it)
    ],
)
def test_refused_vulnerability_indices(name: str) -> None:
    assert not VULN_INDEX_PATTERN.fullmatch(name)


def test_a_snapshot_reads_the_index_it_is_given(indexer: FakeWazuh, client: IndexerClient) -> None:
    indexer.vulnerability_indices["palisade-fixture-run1"] = [vuln("990", "CVE-2099-00001")]
    snapshot = client.vulnerability_snapshot(limit=100, index="palisade-fixture-run1")
    assert snapshot.complete
    assert [f.cve for f in snapshot.findings] == ["CVE-2099-00001"]
    searched = [r["path"] for r in indexer.requests if r["path"].endswith("/_search")]
    assert searched == ["/palisade-fixture-run1/_search"]


def test_a_missing_fixture_index_names_itself(indexer: FakeWazuh, client: IndexerClient) -> None:
    snapshot = client.vulnerability_snapshot(limit=100, index="palisade-fixture-gone")
    assert not snapshot.complete
    assert snapshot.reason == "no index matches palisade-fixture-gone"


def test_an_index_outside_the_pattern_is_never_requested(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    with pytest.raises(WazuhError, match="not a vulnerability index"):
        client.vulnerability_snapshot(limit=100, index="wazuh-alerts-*")
    assert indexer.requests == []
