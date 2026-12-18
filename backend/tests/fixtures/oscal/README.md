# NIST OSCAL schema

`oscal_poam_schema-1.2.3.json` is NIST's JSON Schema for the OSCAL Plan of Action and Milestones
model, release 1.2.3, unchanged:

- Source: https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_poam_schema.json
- SHA-256: `f4fd94487408a9589954b5b92d88965c984d4f79b85365cc574b860898759437`
- License: public domain (a work of the US government; CC0 1.0 worldwide), per the OSCAL
  repository's LICENSE.md

The tests validate every POA&M Palisade exports against it (ADR-0021). `tests/oscal.py` loads
it; the one adjustment it makes is in memory, not in this file: NIST's token pattern uses the
Unicode classes `\p{L}` and `\p{N}`, which Python's `re` cannot read, so they are rewritten to
equivalent Python classes before validating.
