# Palisade Forged

**Engineer. Defend. Govern.**

Palisade Forged is an enterprise security engineering platform for hands-on AI application
security, cloud security (AWS and Azure) and security operations work. It is built in approval-gated
phases; the plan is the Phase 0 architecture document.

## Status

| Phase | Scope | State |
| --- | --- | --- |
| 0 | Discovery and architecture | Approved 2026-11-25 |
| 1 | Secure application foundation | In progress |
| 2 to 6 | Cloud, AI, SecOps, DevSecOps, hardening | Planned |

## Where the code came from

This repository was seeded from **SentinelEdge v1.0.0**
([Bionic-Hacker/Sentinel-Edge@f1fc04c](https://github.com/Bionic-Hacker/Sentinel-Edge)), the
author's previous, completed project. The first commit is a verbatim copy; later commits rebrand
and extend it.

What that means for evidence:

- Application code, tests and security controls carried over from SentinelEdge run and pass here
  (backend and frontend suites), so they count as working code in Palisade Forged.
- **Nothing of Palisade Forged has been deployed to AWS or Azure yet.** Deploy-window evidence,
  WAF blocks, live ZAP scans and the final security assessment belong to SentinelEdge and are kept,
  unchanged, under [docs/heritage/sentineledge](docs/heritage/sentineledge). They must be
  re-earned for Palisade Forged in Phases 2 and 6.
- ADR-0001 to ADR-0030 in [docs/adr](docs/adr) were decided in SentinelEdge and are inherited
  as written. Palisade Forged decisions start at ADR-0031.

## Local development

Requirements: Docker with Compose, Python 3.12+, Node 22+, GNU make, OpenSSL.

```bash
make env     # create .env with random local secrets (never committed)
make dev     # build and start the stack: web http://localhost:8080, API :8000
make test    # backend (throwaway PostgreSQL in Docker) and frontend tests
make check   # everything CI runs: lint, types, tests, security scans
```

No cloud account is needed for local development, and nothing local creates cloud resources.

## Security

See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md). Framework mappings are
mappings and gap analysis only: Palisade Forged does not claim FedRAMP, FISMA, CMMC or ISO
compliance or certification.
