# FedRAMP schemas

FedRAMP's JSON Schemas for vulnerability reporting under the Consolidated Rules for 2026, dated
2026-06-24, unchanged:

| File | Source | SHA-256 |
|---|---|---|
| `fedramp-vulnerability-detail-report-schema-2026-06-24.json` (VER-RPT-VDT, `$schemaVersion` 0.1.1) | https://www.fedramp.gov/schemas/fedramp-vulnerability-detail-report-schema-2026-06-24.json | `92b2918106c0117ba84d14a5da33762dbb5df2acbf5303a806f6d4bbea98f60b` |
| `fedramp-accepted-vulnerability-info-schema-2026-06-24.json` (VER-RPT-AVI, 0.1.1) | https://www.fedramp.gov/schemas/fedramp-accepted-vulnerability-info-schema-2026-06-24.json | `2c17ba6e21abd1951e29cf59d90e69d39468c01eb1ad69a6c690233e196f68e2` |
| `fedramp-common-definitions-schema-2026-06-24.json` (0.4.2) | https://www.fedramp.gov/schemas/fedramp-common-definitions-schema-2026-06-24.json | `19dd37691779171f745ab887444f3604287006af78d261ad76c0cf2dd718e16d` |

Downloaded 2026-12-18. Works of the US government (FedRAMP, GSA), not subject to copyright in
the United States.

The tests validate every FedRAMP report Palisade produces against them (ADR-0022), and
`tests/fedramp_schemas.py` refuses a file whose hash has changed. The schemas refer to one another
by `$id` (`https://fedramp.gov/schemas/...`), so they are registered together and resolved
locally; nothing is fetched. jsonschema checks the `uri` and `date-time` formats only with
optional packages, so the helper checks both itself: absolute URIs, and RFC 3339 date-times with
a time zone. `tests/unit/test_fedramp_schemas.py` proves a bad report is rejected.

When FedRAMP publishes new schema dates, replace the files, their hashes here and in the helper,
and the format tag in the audit record together.
