"""Validate a report against FedRAMP's JSON Schemas of 2026-06-24 (tests/fixtures/fedramp).

Draft 2020-12 schemas that reference one another by their $id, so they are registered together
and resolved locally: nothing is fetched. Until the files are vendored, errors() checks nothing
and says so in the test run's output (ADR-0022).
"""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

HERE = Path(__file__).parent / "fixtures" / "fedramp"
FILES = {
    "vdt": "fedramp-vulnerability-detail-report-schema-2026-06-24.json",
    "avi": "fedramp-accepted-vulnerability-info-schema-2026-06-24.json",
    "common": "fedramp-common-definitions-schema-2026-06-24.json",
}
SHA256: dict[str, str] = {}  # filled in when the files are vendored


def available() -> bool:
    return all((HERE / name).is_file() for name in FILES.values())


@cache
def _validators() -> dict[str, Draft202012Validator]:
    schemas = {}
    for key, name in FILES.items():
        raw = (HERE / name).read_bytes()
        if key in SHA256:
            assert hashlib.sha256(raw).hexdigest() == SHA256[key], f"{name} was changed"
        schemas[key] = json.loads(raw)
    registry: Registry = Registry()
    for schema in schemas.values():
        resource = Resource.from_contents(schema)
        registry = registry.with_resource(schema["$id"], resource)
        registry = registry.with_resource(schema["$id"].replace("://", "://www.", 1), resource)
    out = {}
    for kind in ("vdt", "avi"):
        Draft202012Validator.check_schema(schemas[kind])
        out[kind] = Draft202012Validator(
            schemas[kind], registry=registry, format_checker=FormatChecker()
        )
    return out


def errors(kind: str, document: dict[str, Any]) -> list[str]:
    if not available():
        return []
    return [
        f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message[:300]}"
        for e in _validators()[kind].iter_errors(document)
    ]
