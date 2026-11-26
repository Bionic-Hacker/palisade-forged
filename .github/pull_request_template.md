## Change

## Localhost gate (required before push)
- [ ] `make check` passed locally (lint, types, tests with coverage gate, security checks)
- [ ] `make dev && make smoke && make verify-hardening` passed on localhost
- [ ] Owner ran the slice on their own machine and confirmed it works

## Security checklist
- [ ] No secrets, credentials, or real personal data added
- [ ] Every new endpoint declares its access rule and is enforced server-side
- [ ] Input and output validated with Pydantic models (API) and runtime validators (SPA)
- [ ] New data carries a provenance label; simulated data is labelled in UI and docs
- [ ] Tenant-scoped data carries `tenant_id` and is covered by row-level security (from Slice 2)
- [ ] Threat model / control mapping updated if the attack surface changed
- [ ] Tests added, including negative (security) cases
