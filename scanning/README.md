# Application security scanning

Slice 1 runs these gates in CI (`.github/workflows/ci.yml`) and locally (`make check`):

| Category | Tool       | Scans                                                        |
|----------|------------|--------------------------------------------------------------|
| SAST     | Semgrep    | Python and TypeScript: registry rulesets + the rules in `semgrep/` |
| SAST     | Bandit     | `backend/app`                                                |
| SCA      | pip-audit  | `backend/requirements*.txt` (hash-pinned)                    |
| SCA      | npm audit  | `frontend/package-lock.json`                                 |
| Secrets  | Gitleaks   | working tree and full git history (`.gitleaks.toml`)         |

The project rules in `semgrep/` are tested against their annotated examples
(`semgrep --test scanning/semgrep`): every `ruleid:` line must be flagged and no `ok:` line may be.

Trivy (filesystem and images), Checkov (Dockerfiles, Actions, Terraform), Syft SBOMs and an
authenticated ZAP scan return in Phase 5 (DevSecOps), carried over from SentinelEdge.
