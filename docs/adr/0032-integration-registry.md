# ADR-0032: Integration registry and honest integration status

- **Status:** Accepted
- **Date:** 2026-11-25
- **Phase:** 1 (Palisade Forged)

## Context
Palisade Forged will connect to AWS, Azure, Entra ID, Microsoft Sentinel, Splunk, model providers,
GitHub and endpoint tools. Some will be real; Defender for Endpoint, Sophos and ConnectWise have no
authorised tenant and must ship as simulations. The platform must never present a simulation, or an
untested configuration, as a working connection.

## Decision
- **Definitions in code** (`app/integrations/catalogue.py`): provider, auth method, least-privilege
  permissions, prerequisites, required settings, data sources, actions and the phase that builds the
  live adapter. Reviewed like code.
- **Observations in the database**: `integration_states` holds the latest status;
  `integration_connection_tests` keeps every test (append-only for the app role). Each test is also
  an audit record (`integration.tested`).
- **One adapter interface** (`test_connection`), with a `REAL` or `SIMULATED` mode.
- **`check_result` enforces the rules** before anything is stored: only a REAL adapter whose live
  test passed may report `connected`; its data carries the integration's own real provenance; a
  simulation always reports `simulated` with `SIMULATED` data; no real provenance without a
  connection.
- **Provenance gains** `REAL_AZURE`, `REAL_EXTERNAL`, `IMPORTED` and `MANUAL` (migration 0019).
- Every role can read the registry; only ADMIN and SECURITY_ENGINEER run tests. Setting values,
  including secrets, are never returned; only the names of missing `PALISADE_*` variables.

## Security impact
Addresses the risk of overstating integrations and evidence (spec rules 2 to 4, 11 and 12).
Connection tests are rate limited as expensive calls and use credentials only server-side.

## Alternatives considered
- Definitions in the database: editable at runtime, but then an admin could edit a simulation into
  a "real" integration. Rejected.
- A boolean `is_simulated` flag on records: too easy to forget. Provenance on every record, checked
  at the adapter boundary, is stricter.

## Consequences
In Phase 1 no adapter has a live client, so every real integration reports `not_configured` or
`not_verified`. Live adapters arrive in Phases 2 to 5, each with a contract test.
