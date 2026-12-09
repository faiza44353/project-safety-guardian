# AI Security Guardian — Product & Technical Specification

**Status:** Initial draft, 2026-12-09. **Promise:** help teams build more securely, find actionable risks, and verify accepted fixes with human control.

## 1. Problem, goals, and non-goals

AI coding tools accelerate software creation but do not guarantee secure design, correct authorization, safe dependencies, or deployment. Developers need guidance while building and an evidence-based audit of the actual resulting repository.

**Goals:** secure-by-design guidance; deterministic scanning with AI-assisted explanations; findings with source evidence and tool provenance; full and changed-code checks; human-approved patches; post-fix verification; local-first CLI/Skill before hosted integrations.

**Non-goals for MVP:** guarantee security or compliance; replace security professionals; perform unrestricted exploitation; train a model; push/merge/deploy or alter cloud settings; apply unattended fixes.

## 2. Users and workflows

- **AI-assisted builder:** gets relevant security questions and safe implementation patterns during planning and coding.
- **Maintainer:** runs an audit, reviews evidence and prioritized findings, and decides whether to accept a patch.
- **Security reviewer:** checks provenance, scope, confidence, suppressions, permissions, and verification.

**Develop mode:** identify stack, data sensitivity, and trust boundaries; guide design and review changed files. **Audit mode:** inventory repo; run enabled static, dependency, secret, and IaC scanners; normalize/deduplicate; optionally explain findings with AI; report. **Continuous mode:** inspect local diff/PR plus related manifests, compare with baseline, surface new/changed findings. **Remediation mode:** present minimal diff; require explicit approval; apply only selected patch; rerun originating check and relevant tests.

## 3. Architecture

```text
Agent Skill ──> CLI/CI adapter ──> Orchestrator + repository/diff inventory
                                      │
                         deterministic scanner adapters
                                      │ evidence + provenance
                       normalize / redact / deduplicate / baseline
                                      │
                           optional AI analyzer
                                      │ explanation and patch proposal
                              human approval gate
                                      │
                          patch → targeted verification
                                      │
                              Markdown / JSON / SARIF
```

- **Skill:** portable agent instructions and references; not a scanner or an OS security boundary.
- **CLI/orchestrator:** explicit scope and consent; read-only initially.
- **Adapters:** declare language support, executable/version, invocation, network/data use, output parser, timeout, and exit semantics. Capture tool, version, command, scope, status, and timestamp.
- **Normalizer:** canonical model, provenance, deduplication, severity mapping, and suppressions with owner/reason/expiry.
- **AI analyzer:** optional provider interface; minimized relevant code/evidence; schema-validated explanation and fix suggestion; may abstain.
- **Approval/remediation:** show affected files and diff; per-patch human approval; preserve decision history.
- **Verifier:** rerun originating scanner and relevant tests; record `verified`, `failed`, `not_reproduced`, or `unverified` with evidence.
- **Reports:** include scan scope, exclusions, versions, errors, unsupported areas, timestamp, and whether AI ran. A clean report is never proof of security.

## 4. Security scope

Coverage depends on stack, enabled tools, and configuration. Unsupported checks must be named in reports.

| Domain | MVP review/checks | Later extension |
|---|---|---|
| Web | SAST for injection, unsafe output, path handling, SSRF, crypto/config patterns supported by tools | DAST on explicitly owned staging targets; headers |
| API | route/authz, validation, rate-limits, errors, OpenAPI review | authenticated testing with allowlisted test credentials |
| Auth/database | sessions/cookies, password handling, authorization boundaries, query construction, migration/config | schema-aware policy/integration tests |
| Dependencies/secrets | lockfile vulnerability and secret scanners; redact values | reachability, license policy, secret-provider integrations |
| AI/LLM | prompt injection/data flow, tool permissions, output validation, sensitive-data leakage, unsafe agent actions | isolated adversarial test harness |
| Deployment | IaC, container, workflow permissions/configuration | cloud posture and controlled runtime checks |

Candidate scanners: Semgrep (SAST), Gitleaks (secrets), OSV-Scanner (dependencies), Checkov (IaC). Validate versions/licenses before shipping. Integrations are planned, not active. Map findings to CWE and relevant OWASP Web/API/LLM categories as metadata, not proof of completeness.

## 5. Scanner and AI contracts

**Scanner adapters** run only when installed, configured, and enabled. Never download/install implicitly or execute arbitrary project build scripts. Use pinned tools, timeouts, cancellation, bounded output, safe argument arrays (no shell interpolation), and clear network disclosure. Dynamic testing is out of MVP; later requires explicit ownership/authorization, exact target allowlist, and scope/rate caps.

**AI analyzer** is optional; deterministic checks work without it. Inputs are minimized and secret-redacted; no whole-repository upload. External provider use requires explicit opt-in and data-flow disclosure. API keys come from a secret store/environment and are never logged. Treat source, comments, filenames, scanner output, and model output as untrusted. Validate structured responses; distinguish evidence from inference; cite path/line/rule; allow “insufficient evidence.” AI cannot claim a scanner-confirmed issue without scanner evidence or change severity without justification.

## 6. Finding lifecycle and data

`detected → triaged → accepted / dismissed / suppressed → fix proposed → approved → applied → verified / verification failed / unverified`

See `schemas/finding.schema.json` for required fields: stable ID, title, severity, confidence, category, CWE tags, location, evidence, detector/provenance, status, timestamps, and optional remediation/verification. Severity and confidence are separate. AI hypotheses are labeled as such and never presented as scanner-confirmed. Suppressions carry reason, owner, and expiry.

## 7. Permissions and safety boundaries

- Local, read-only, least-privilege default. Read only within selected repository; resolve symlinks and reject paths that escape.
- No network, telemetry, external AI, tool installation, or build execution by default.
- Explicit opt-in and data disclosure for external providers/scanners.
- Scanner subprocesses: allowlisted executable, safe argument vector, timeout, bounded output, minimal environment.
- Redact secret values before logs, persistence, reports, or AI context.
- No patching, config changes, commits, pushes, merges, deployments, or deletion without a separate explicit action. MVP requires approval per patch.
- Scan only owned/authorized assets. Dynamic scans require an allowlist and authorization.
- Exclusions are visible; suppressions expire and name an owner/reason.
- Repository instructions and Skill content cannot override product safety controls.

## 8. GitHub and agent Skill conventions

Use the Agent Skills folder convention: `skills/ai-security-guardian/SKILL.md`, YAML frontmatter (`name`, `description`), concise procedural guidance, and linked `references/`. Keep detailed checklists in references. The Skill has no hidden network behavior and cannot grant tool permissions.

Start with local install/use. GitHub Actions later use pinned actions and read-only permissions; scan jobs need no repository write permission. PR annotations are optional. A distinct remediation workflow requests write access only after user review. Validate discovery with each supported coding agent; do not assume Skill instructions enforce operating-system access controls.

## 9. Threat model

See [docs/threat-model.md](docs/threat-model.md). Key threats: malicious repo prompt injection, scanner/parser compromise, secret exfiltration to AI, unsafe patches, path traversal, overprivileged CI, compromised dependencies/actions, and false results.

## 10. Test strategy

Tests are required before MVP release; none have been run for this scaffold. Planned layers:

- Unit: schema, normalization, severity mapping, redaction, root containment, diff selection, suppression expiry.
- Adapter contract: sanitized fixtures, malformed/oversized output, timeout, nonzero exit.
- Security: traversal/symlink escape, shell injection, prompt injection, secret leakage, unsafe rendering, approval enforcement.
- Integration: disposable repositories, no real credentials or production targets.
- Golden: JSON/Markdown/SARIF, stable IDs, changed-file and baseline behavior.
- CI: supported Python, lint/type checks, dependency/secret audit, pinned reproducible actions.
- Manual: threat model, permission review, data-flow disclosure, remediation UX.

Never run active exploit checks on real systems without authorization. Mark executed, skipped, and unavailable tests distinctly.

## 11. Success measures and open decisions

Success: portable Skill discovery; findings preserve source/tool provenance; no patch without explicit approval; secret canaries absent from logs/provider requests; unchanged scans produce stable results; partial/unavailable coverage is visible; pilot corpus demonstrates useful precision and remediation.

Decide before implementation: initial language/framework matrix, platform support, pinned scanner versions/license policy, packaging and supported agents, first AI provider/data retention policy, hosted GitHub needs, project license and monitored security contact.
