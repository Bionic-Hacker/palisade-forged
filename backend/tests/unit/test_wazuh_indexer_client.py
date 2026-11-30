"""The Wazuh indexer client (ADR-0010): alerts read incrementally over pinned TLS."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

import pytest

from app.integrations import wazuh_indexer as indexer_module
from app.integrations.probe import parse_target
from app.integrations.safe_http import SafeSession, Tls
from app.integrations.wazuh import WazuhAuthError, WazuhError
from app.integrations.wazuh_indexer import Cursor, IndexerClient, parse_alert
from tests.fake_wazuh import FakeWazuh, alert, running_fake_wazuh

NET = {"timeout_seconds": 3.0, "allow_loopback": True}
SINCE = datetime(2026, 11, 27, tzinfo=UTC)


@pytest.fixture
def indexer() -> Iterator[FakeWazuh]:
    with running_fake_wazuh(common_name="wazuh.indexer") as server:
        server.alerts = [
            alert("1764363600.1", at="2026-11-28T21:00:00.000+0000", level=5),
            alert("1764363600.2", at="2026-11-28T21:00:00.000+0000", level=10, rule_id="5712"),
            alert("1764363700.3", at="2026-11-28T21:01:40.000+0000", level=2),  # noise
            alert("1764000000.9", at="2026-11-24T16:00:00.000+0000", level=7),  # too old
        ]
        yield server


@pytest.fixture
def client(indexer: FakeWazuh) -> Iterator[IndexerClient]:
    target = parse_target(indexer.url, allow_http=False, default_port=9200)
    with SafeSession(target, tls=Tls(verify=False, pin_sha256=indexer.sha256), **NET) as session:
        yield IndexerClient(session, indexer.login)


def test_counts_and_reads_alerts_since_a_time_above_a_level(client: IndexerClient) -> None:
    assert client.count_since(SINCE, min_level=3) == 2
    alerts, cursor = client.alerts_after(since=SINCE, cursor=None, min_level=3, limit=100)
    assert [a.alert_id for a in alerts] == ["1764363600.1", "1764363600.2"]
    first = alerts[0]
    assert first.detected_at == datetime(2026, 11, 28, 21, 0, tzinfo=UTC)
    assert (first.rule_id, first.rule_level, first.mitre_techniques) == ("5710", 5, ("T1110.001",))
    assert (first.agent_id, first.agent_name) == ("001", "dc01.corp.example")
    assert cursor == alerts[-1].cursor


def test_reading_resumes_after_the_cursor_and_loses_nothing_in_the_same_second(
    indexer: FakeWazuh, client: IndexerClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(indexer_module, "PAGE_SIZE", 1)
    alerts, cursor = client.alerts_after(since=SINCE, cursor=None, min_level=3, limit=1)
    assert [a.alert_id for a in alerts] == ["1764363600.1"]
    # The next alert has the very same timestamp: the id breaks the tie.
    alerts, cursor = client.alerts_after(since=SINCE, cursor=cursor, min_level=3, limit=10)
    assert [a.alert_id for a in alerts] == ["1764363600.2"]
    indexer.alerts.append(alert("1764364000.4", at="2026-11-28T21:06:40.000+0000", level=7))
    alerts, _ = client.alerts_after(since=SINCE, cursor=cursor, min_level=3, limit=10)
    assert [a.alert_id for a in alerts] == ["1764364000.4"]
    assert [cursor.timestamp, cursor.alert_id] in [s.get("search_after") for s in indexer.searches]


def test_a_refused_login_and_a_missing_permission_are_named(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    indexer.forbidden.add("/wazuh-alerts-*")
    with pytest.raises(WazuhError, match="may not read wazuh-alerts"):
        client.count_since(SINCE, min_level=3)
    indexer.password = "changed"  # nosec B105
    with pytest.raises(WazuhAuthError, match="indexer refused the stored login"):
        client.count_since(SINCE, min_level=3)


def test_alerts_are_parsed_defensively() -> None:
    good = {"_source": alert("1.1"), "sort": [1764363600000, "1.1"]}
    assert parse_alert(good) is not None
    assert parse_alert("nope") is None
    assert parse_alert({"_source": alert("1.1")}) is None  # no sort position
    for broken in (
        {**alert("1.1"), "timestamp": "yesterday"},
        {**alert("1.1"), "rule": {"id": "1", "level": "high", "description": "x"}},
        {**alert("1.1"), "rule": {"id": "1", "level": True, "description": "x"}},
        {**alert("1.1"), "rule": {"id": "1", "level": 99, "description": "x"}},
        {**alert("1.1"), "rule": "not a dict"},
    ):
        assert parse_alert({"_source": broken, "sort": [1, "1.1"]}) is None
    long = alert("1.2", title="x" * 999)
    long["full_log"] = "y" * 9999
    long["rule"]["mitre"] = {"id": "T1059", "tactic": "Execution"}  # a string, not a list
    parsed = parse_alert({"_source": long, "sort": [1, "1.2"]})
    assert parsed is not None
    assert (len(parsed.title), len(parsed.full_log or "")) == (300, 2000)
    assert parsed.mitre_techniques == ("T1059",)


def test_cursors_survive_storage_and_reject_garbage() -> None:
    cursor = Cursor(1764363600000, "1764363600.2")
    assert Cursor.decode(cursor.encode()) == cursor
    for garbage in (None, "", "not json", "[1]", '[true, "x"]', "[1, 2]", '{"a": 1}'):
        assert Cursor.decode(garbage) is None


def test_a_refused_query_carries_the_indexers_reason(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    indexer.search_error = {
        "error": {
            "root_cause": [
                {
                    "type": "illegal_argument_exception",
                    "reason": "Text fields are not optimised for sorting\u0007 [id]",
                }
            ],
            "type": "search_phase_execution_exception",
        },
        "status": 400,
    }
    with pytest.raises(WazuhError) as refused:
        client.alerts_after(since=SINCE, cursor=None, min_level=3, limit=10)
    assert str(refused.value) == (
        "the Wazuh indexer answered 400 (illegal_argument_exception: "
        "Text fields are not optimised for sorting [id])"
    )
    indexer.search_error = {"error": "a plain string"}
    with pytest.raises(WazuhError, match=r"^the Wazuh indexer answered 400$"):
        client.count_since(SINCE, min_level=3)


def test_the_query_tolerates_indices_without_the_sort_fields(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    client.alerts_after(since=SINCE, cursor=None, min_level=3, limit=10)
    sort = indexer.searches[-1]["sort"]
    assert sort == [
        {"timestamp": {"order": "asc", "unmapped_type": "date"}},
        {"id": {"order": "asc", "unmapped_type": "keyword"}},
    ]
    since = indexer.searches[-1]["query"]["bool"]["filter"][1]["range"]["timestamp"]["gte"]
    assert since == "2026-11-27T00:00:00Z"


def test_the_server_api_registered_as_the_indexer_is_named(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    indexer.role = "api"
    with pytest.raises(WazuhError, match=r"not the Wazuh indexer \(the Wazuh server API"):
        client.count_since(SINCE, min_level=3)


def test_alerts_from_another_tenants_audit_trail_are_left_out(
    indexer: FakeWazuh, client: IndexerClient
) -> None:
    indexer.alerts = [
        alert("1764363600.1", level=10, rule_id="100202", palisade_tenant="lab"),
        alert("1764363600.2", level=10, rule_id="100202", palisade_tenant="other-co"),
        alert("1764363600.3", level=10, rule_id="5712"),  # an agent's alert names no tenant
    ]
    alerts, _ = client.alerts_after(since=SINCE, cursor=None, min_level=3, limit=10, tenant="lab")
    assert [a.alert_id for a in alerts] == ["1764363600.1", "1764363600.3"]
    assert client.count_since(SINCE, min_level=3, tenant="lab") == 2
    guard = indexer.searches[0]["query"]["bool"]["must_not"]
    assert guard == [
        {
            "bool": {
                "filter": [{"exists": {"field": "data.palisade.tenant"}}],
                "must_not": [{"term": {"data.palisade.tenant": "lab"}}],
            }
        }
    ]
    # Without a tenant (the client on its own), nothing is filtered.
    alerts, _ = client.alerts_after(since=SINCE, cursor=None, min_level=3, limit=10)
    assert len(alerts) == 3
