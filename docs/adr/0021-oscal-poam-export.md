# ADR-0021: The POA&M, exported in NIST OSCAL

- Status: Accepted
- Date: 2026-12-17
- Slice: Phase 3, after Slice 2

## Context
A Plan of Action and Milestones (POA&M) is how US federal programs, and the private programs that
follow them, track known weaknesses to closure: what was found, when it must be fixed, what is
being done, and what risk has been accepted. FedRAMP requires one from cloud providers, and
publishes guidance for expressing it in OSCAL, NIST's Open Security Controls Assessment Language:
machine-readable JSON, XML or YAML with a published schema per model. Palisade already holds everything a
POA&M's vulnerability rows need: each finding's deadline and the rule that set it (ADR-0013,
ADR-0020), the fix the tool names, risk exceptions with who asked and who approved (ADR-0014),
and when each finding opened, resolved or reopened.

## Decision: export the vulnerability POA&M in OSCAL 1.2.3 JSON
`GET /api/v1/reports/poam` returns an OSCAL `plan-of-action-and-milestones` document, version
1.2.3 (NIST's latest release when this was built). The Manager Report page downloads it. It needs
`reports:export` (Vulnerability Manager, Auditor) and is audited like the report's CSV, with the
document's UUID and item count.

| OSCAL | From Palisade |
|---|---|
| `poam-items`, one per finding | Open findings, and those resolved in the last 0 to 366 days (default 90) |
| `observations` | What was found, by which tool (a component), on which host (an inventory item), and when |
| `risks` | Severity, score, KEV, EPSS, the CVE as a threat id; the deadline; status |
| risk `status` | `open`; `deviation-requested` (an exception waiting for approval); `deviation-approved` (an exception in force); `closed` (resolved) |
| risk `remediations` | The tool's fix, with the deadline as a milestone task; `completed` once resolved |
| risk `risk-log` | Opened, resolved and reopened, and an accepted risk with its reason and expiry, in time order |
| `local-definitions` | The tools as components (with their provenance), the hosts as inventory items (address, FQDN, exposure) |

Properties OSCAL does not define (provenance, deadline tier and policy, overdue, scanner test)
use a namespace of Palisade's own. Every UUID except the document's is derived from Palisade's
ids (UUID version 5), so the same finding keeps the same item, risk and observation across
exports; the document's UUID is new on every export, as OSCAL asks when content may have
changed. The document names its system by the tenant's id, because Palisade has no OSCAL system
security plan to import.

## Decision: valid by NIST's schema, proven in the tests
NIST's JSON Schema for the model (`oscal_poam_schema.json`, release 1.2.3, public domain) is kept
in `backend/tests/fixtures/oscal/` with its SHA-256, and every export the tests make is validated
against it with `jsonschema`, a development dependency only. The schema's token pattern uses the
Unicode classes `\p{L}` and `\p{N}`, which Python's `re` cannot read; the test helper rewrites them
to equivalent classes in memory. OSCAL's Metaschema constraints beyond the JSON Schema (allowed
property names in NIST's own namespace) are respected by using only NIST-defined names in NIST's
namespace and Palisade's namespace for the rest, but are not machine-checked here.

OSCAL requires at least one POA&M item. With nothing in scope the API answers 409
(`nothing_to_export`) rather than inventing a placeholder.

## Decision: simulated data only on request, and then labelled
By default the POA&M holds findings from live tools only, like the Manager Report. With
`include_simulated=true` it also holds findings from SIMULATED tools; the document's title then
ends "(includes SIMULATED data)" and every risk carries its provenance. `make demo-poam` builds a
throwaway tenant from the simulated tools, with an approved and a waiting exception, downloads
the POA&M with simulated data included, checks it against the schema and saves it to
`lab/demo/` (git-ignored), so the export can be tried without a lab.

## What it is not
Not a FedRAMP POA&M. It uses no FedRAMP extensions, and FedRAMP's template asks for fields
Palisade does not hold: the controls each weakness affects, vendor dependencies, a POA&M owner
per item, and operational requirements. It is the vulnerability part of a POA&M in a format
other tools can read and check. Palisade never claims compliance with FedRAMP or any framework.

## Consequences
- An organisation that keeps its POA&M in a GRC tool can import Palisade's instead of retyping it.
- Mapping findings to NIST SP 800-53 controls (an OSCAL component definition) is a separate,
  later piece of work.
- Upgrading to a later OSCAL release means replacing the vendored schema and its hash, and the
  tests show what changed.
