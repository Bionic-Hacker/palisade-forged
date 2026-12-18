"""FedRAMP's schemas are vendored, pinned, and actually reject a bad report (ADR-0022)."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from tests.fedramp_schemas import errors

GOOD: dict[str, Any] = {
    "certificationPackageOverviewUri": "https://trust.example.com/package.json",
    "reportPeriod": {"from": "2026-11-18T00:00:00Z", "to": "2026-12-18T00:00:00+00:00"},
    "vulnerabilities": [
        {
            "providerTrackingId": "PF-1",
            "detection": {"detectedAt": "2026-12-01T09:00:00Z", "detectionSource": "Greenbone"},
            "vulnerabilityDescription": "OpenSSH signal handler race",
            "currentRating": 2,
            "overdueStatus": {"isOverdue": False},
            "painReductionEvents": [{"reducedAt": "2026-12-02T09:00:00Z", "rating": 2}],
        }
    ],
}


def test_a_good_report_is_valid() -> None:
    assert errors("vdt", GOOD) == []
    avi = {
        "certificationPackageOverviewUri": GOOD["certificationPackageOverviewUri"],
        "reportPeriod": GOOD["reportPeriod"],
        "acceptedVulnerabilities": [
            {
                "vulnerabilityDetail": GOOD["vulnerabilities"][0],
                "acceptanceRationale": "Risk accepted",
            }
        ],
    }
    assert errors("avi", avi) == []


@pytest.mark.parametrize(
    ("path", "value", "expected"),
    [
        (("certificationPackageOverviewUri",), "not a uri", "is not a 'uri'"),
        (("reportPeriod", "from"), "2026-13-01T00:00:00Z", "is not a 'date-time'"),
        (("reportPeriod", "to"), "2026-12-18", "is not a 'date-time'"),
        (("reportPeriod", "to"), "2026-12-18T00:00:00", "is not a 'date-time'"),  # no time zone
        (("vulnerabilities", 0, "currentRating"), 6, "is not one of"),
        (("vulnerabilities", 0, "finalDisposition"), "Closed", "is not one of"),
        (("vulnerabilities", 0, "overdueStatus"), {"isOverdue": True}, "'explanation'"),
    ],
)
def test_a_bad_report_is_rejected(path: tuple[Any, ...], value: object, expected: str) -> None:
    doc = copy.deepcopy(GOOD)
    target: Any = doc
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    problems = errors("vdt", doc)
    assert any(expected in p for p in problems), problems


def test_required_fields() -> None:
    doc = copy.deepcopy(GOOD)
    del doc["vulnerabilities"][0]["detection"]
    assert any("'detection' is a required property" in p for p in errors("vdt", doc))
