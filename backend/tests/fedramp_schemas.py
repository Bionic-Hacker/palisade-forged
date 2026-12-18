"""Validate a report against FedRAMP's JSON Schemas of 2026-06-24 (tests/fixtures/fedramp).

Draft 2020-12 schemas that reference one another by their $id, so they are registered together
and resolved locally: nothing is fetched. Each file's SHA-256 is pinned (see the README there).

jsonschema checks the "uri" and "date-time" formats only with optional packages, so both are
checked here instead, strictly: RFC 3339 date-times with a time zone, and absolute URIs.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

HERE = Path(__file__).parent / "fixtures" / "fedramp"
FILES = {
    "vdt": "fedramp-vulnerability-detail-report-schema-2026-06-24.json",
    "avi": "fedramp-accepted-vulnerability-info-schema-2026-06-24.json",
    "common": "fedramp-common-definitions-schema-2026-06-24.json",
}
SHA256 = {
    "vdt": "92b2918106c0117ba84d14a5da33762dbb5df2acbf5303a806f6d4bbea98f60b",
    "avi": "2c17ba6e21abd1951e29cf59d90e69d39468c01eb1ad69a6c690233e196f68e2",
    "common": "19dd37691779171f745ab887444f3604287006af78d261ad76c0cf2dd718e16d",
}
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
FORMATS = FormatChecker()


@FORMATS.checks("date-time", raises=ValueError)
def _date_time(value: object) -> bool:
    if not isinstance(value, str):
        return True
    if not _RFC3339.match(value):
        return False
    datetime.fromisoformat(value.upper().replace("Z", "+00:00"))  # raises on 2026-13-99
    return True


@FORMATS.checks("uri", raises=ValueError)
def _uri(value: object) -> bool:
    if not isinstance(value, str):
        return True
    parts = urlsplit(value)
    return bool(parts.scheme) and bool(parts.netloc or parts.path) and " " not in value


def available() -> bool:
    return all((HERE / name).is_file() for name in FILES.values())


@cache
def _validators() -> dict[str, Draft202012Validator]:
    schemas = {}
    for key, name in FILES.items():
        raw = (HERE / name).read_bytes()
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
        out[kind] = Draft202012Validator(schemas[kind], registry=registry, format_checker=FORMATS)
    return out


def errors(kind: str, document: dict[str, Any]) -> list[str]:
    return [
        f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message[:300]}"
        for e in _validators()[kind].iter_errors(document)
    ]
