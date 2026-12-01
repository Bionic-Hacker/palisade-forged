# Intelligence samples for tests

Trimmed copies of real public data, read on 2026-11-30 (ADR-0013):

- `kev-sample.json`: three real entries from CISA's Known Exploited Vulnerabilities catalog,
  version 2026.11.27 (cisagov/kev-data), with the envelope's `count` set to three. CC0.
- `vulnrichment-*.json`: the CISA-ADP SSVC metric of two real CVE records from
  cisagov/vulnrichment, every other part of the record removed. CC0.

No EPSS sample is stored: the tests build FIRST's documented answer shape inline, with values
marked as invented.
