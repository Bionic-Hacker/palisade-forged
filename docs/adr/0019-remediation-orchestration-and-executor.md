# ADR-0019: Remediation orchestration, and the executor's boundary

- **Status:** Proposed
- **Date:** 2026-12-16
- **Phase:** 4 (Remediation)

## Context
Palisade decides what to fix first and by when (ADR-0013), records accepted risk (ADR-0014),
groups findings by the one fix that closes them, and resolves a finding only when a complete read
or a fresh scan no longer reports it (ADR-0012, ADR-0017). It does not get the fix made: the
fixing team retypes the deadline into its own tool, and nothing links the change back.

In an enterprise the vulnerability management team does not patch hosts; operations teams do,
through their own tools (configuration management, endpoint management, an RMM) and change
process. A managed service provider's clients already have an RMM that deploys patches. What is
missing in both is the governance around the fix, not another way to run it.

The Phase 0 threat model names the highest risk: Palisade holds credentials to the tools it
connects to, so its compromise becomes a compromise of everything connected. Today that risk is
bounded because every tool account is read-only (TB4, ADR-0009, ADR-0017). Executing fixes needs
rights to change endpoints, which removes that bound unless the design restores it. An RMM used
this way is a known attack path: the 2021 Kaseya VSA incident pushed ransomware to managed
service providers' clients through one.

## Decision: orchestrate first, execute last and optionally
Phase 4 is built in this order, each slice usable on its own:

1. **Remediation plans.** A remediation group becomes a plan: hosts, owner, maintenance window,
   execution level and approval (four eyes, ADR-0005). Level 1 is automatic for pre-approved
   routine updates; level 2 needs an approval per plan; level 3 is manual only. The level follows
   the asset's exposure and criticality, and a plan never runs outside its window.
2. **Hand-off.** A plan opens a change or ticket in the fixing team's system (ServiceNow, Jira, or
   an RMM or PSA) through a connector with the narrowest write permission that system offers, and
   links it back to its findings.
3. **Verification.** A finding resolves only on a clean rescan or complete read, never because a
   ticket, script or job reported success. A ticket closed while its finding is still reported is
   flagged.
4. **Execution, optional and off by default**, through the executor below.

## Decision: the executor is a separate service that pulls signed, approved jobs
- It runs as its own service, with its own credentials for endpoints, on a network the web
  interface and API cannot reach. The API never holds endpoint credentials.
- It pulls jobs; nothing pushes commands to it.
- A job names a playbook from an allowlist kept in the repository and reviewed like code, with
  parameters checked against that playbook's schema (a package name, a host from the plan).
  There is no free-text command, script or shell field anywhere in the path.
- A job is valid only with an approved plan, inside its window, for hosts in that plan, and
  signed with a key the API does not hold. The executor checks all of these before it acts,
  so a stolen session, a compromised API or a forged database row cannot create a runnable job.
- Every job, its approval, its output and its result go to the hash-chained audit log
  (ADR-0011) and to Wazuh, with rules for jobs outside a window or failing verification.
- Each playbook runs a dry run (Ansible check mode or its equivalent) shown before approval, is
  idempotent, has a timeout, and takes a snapshot or backup first where the host allows it.
  Rollback is that snapshot: many package upgrades cannot be reversed cleanly.
- Scanning and fixing never share an account. Scanning accounts stay read-only.

## Security impact
Introduces trust boundary TB9 (executor → endpoints). Addresses the platform-compromise risk for
the new write path by keeping endpoint credentials out of the API, requiring signed approvals the
API cannot forge, and allowlisting playbooks. New risk accepted only when execution is switched
on: the executor host and its signing key become high-value targets, and are hardened, monitored
and kept out of the API's reach accordingly. Containment (isolating hosts, blocking addresses)
is out of scope; it belongs to incident response (Phase 5).

## Alternatives considered
- **Execute from the API through Wazuh Active Response or an RMM API with a write account.**
  Simplest, but a compromised API could then act on every endpoint. Rejected.
- **Free-form scripts per plan.** Flexible, but turns any approval mistake into arbitrary code
  execution and cannot be reviewed in advance. Rejected in favour of allowlisted playbooks.
- **No execution at all.** Viable, and the default: plans, hand-off and verification carry most
  of the value. Execution stays optional for clients who want it.

## Consequences
Plans, hand-off and verification can ship without changing Palisade's read-only posture toward
endpoints. Execution needs its own threat-model update, the signing-key design, and lab proof on
`lab-linux-01` (Ansible) and the Windows test VM (WinRM) before it is offered. This ADR becomes
Accepted, or is revised, when Phase 4's first slice is planned.
