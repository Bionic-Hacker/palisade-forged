"""Validate a document against NIST's OSCAL 1.2.3 POA&M schema (tests/fixtures/oscal)."""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, FormatChecker

SCHEMA = Path(__file__).parent / "fixtures" / "oscal" / "oscal_poam_schema-1.2.3.json"
SHA256 = "f4fd94487408a9589954b5b92d88965c984d4f79b85365cc574b860898759437"


@cache
def validator() -> Draft7Validator:
    raw = SCHEMA.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA256, "the vendored OSCAL schema was changed"
    # \p{L} (a letter) and \p{N} (a number) in Python's re: a word character that is not a
    # digit or underscore, and a Unicode digit. NIST's token pattern is the only place they occur.
    text = raw.decode().replace("\\\\p{L}", "[^\\\\W\\\\d_]").replace("\\\\p{N}", "\\\\d")
    schema = json.loads(text)
    Draft7Validator.check_schema(schema)
    return Draft7Validator(schema, format_checker=FormatChecker())


def errors(document: dict[str, Any]) -> list[str]:
    """Every way the document breaks the schema, as path: message. Empty when it is valid."""
    return [
        f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message[:300]}"
        for e in sorted(validator().iter_errors(document), key=lambda e: list(e.absolute_path))
    ]
