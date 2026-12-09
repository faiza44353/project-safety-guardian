# Threat Model

**Scope:** local CLI, agent Skill, scanner adapters, optional AI provider, CI workflow, remediation workflow. Initial working model; update as integrations are implemented.

## Assets and boundaries

Assets: source and design details, credentials, findings, baselines/configuration, developer and CI credentials, scan integrity, availability, and trust in verification. Boundaries: repository content→CLI/parser; CLI→scanner; source/findings→AI provider; AI output→report/patch; approved patch→working tree; CI→GitHub/actions/services.

## Adversaries and assumptions

An adversary may control a dependency, pull request, source comment, filename, scanner output, or model response. A developer may misconfigure exclusions or approve an unsafe proposal. The user is authorized for repositories they scan. Host OS, runtime, and explicitly installed scanners are initially trusted but remain supply-chain risks.

## Abuse cases and controls

| Abuse case | Impact | Control |
|---|---|---|
| Prompt injection in code tells AI to reveal secrets or ignore policy | Data leak/unsafe advice | Treat content as quoted untrusted data; minimize context; validate output; analyzer has no patch/tool authority |
| Secrets are sent externally or printed | Credential compromise | Redact before output/provider; local-only default; explicit provider opt-in; canary tests |
| Path/symlink escapes root | Arbitrary read/write | Canonical root checks; revalidate patch paths; traversal/symlink tests |
| Crafted scanner output injects terminal/Markdown/HTML | Misleading report/code execution | Escape output; validate schema; cap output; never evaluate scanner data |
| Repo triggers shell injection or resource exhaustion | Host compromise/CI outage | No shell interpolation; allowlisted executables; timeout, size and resource limits |
| AI suggests destructive or vulnerable patch | Regression/data loss | Per-patch human diff approval; narrow patch; tests and scanner verification; no auto-commit |
| Overprivileged CI action/token is compromised | Repo modification/secret theft | Read-only permissions; pin actions; no fork secrets; isolated runner; separate reviewed write workflow |
| Dependency/action supply chain compromised | Execution/tampering | Pin and review updates, lock dependencies, isolate runners, audit release provenance |
| Baseline or exclusion hides risk | False assurance | Visible exclusions and baseline diffs; owner/reason/expiry; full scan; report coverage/errors |
| False negative or misleading clean status | Vulnerability ships | Never claim secure; name scope, checks run, gaps, and failures |
| DAST targets third party | Unauthorized disruption | Disabled by default; exact allowlist and authorization; rate/scope caps |

## Invariants and residual risk

- Scanner and AI output are data, never instructions to the orchestrator.
- AI cannot claim scanner confirmation without evidence.
- No network egress or repository mutation by default.
- Secret values do not enter reports or AI context.
- Every applied change has attributable approval and a verification outcome.
- Partial/failed/skipped scans are not marked clean.

Scanners miss issues and can be compromised; models can be wrong; humans can approve harmful fixes; local host compromise is out of scope; pinning does not eliminate publisher compromise. Production use requires security review and documented provider data handling.
