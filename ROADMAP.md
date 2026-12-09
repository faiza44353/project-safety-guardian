# MVP Roadmap

Sequence deterministic local checks and safety controls before AI-driven remediation.

## Phase 0 — Foundation (scaffold)

- [x] Product direction and Skill/scanner/AI distinction
- [x] Threat model and least-privilege defaults
- [x] Skill convention, finding schema, example config, starter CLI, CI notice
- [ ] Confirm supported environments, license/contact, scanner versions

**Exit:** maintainers agree on supported environment and scope.

## Phase 1 — Trustworthy local audit

Implement repository-root validation, pinned Semgrep/Gitleaks/dependency adapters, optional IaC adapter, normalized results, redaction, provenance, Markdown/JSON reports, timeouts/output limits/cancellation, visible errors/exclusions, and sanitized parser/security fixtures.

**Exit:** local audit works on fixtures; no implicit install/network; gaps and failures visible.

## Phase 2 — Change checks and GitHub CI

Add diff-aware scanning and manifest context, stable identities and baselines, suppression owner/reason/expiry, pinned GitHub Actions, read-only permissions, artifacts, PR summary.

**Exit:** PR checks show new issues predictably; CI cannot write to repository.

## Phase 3 — AI analysis and secure coding Skill

Validate Skill discovery on target agents; add opt-in provider adapter, minimized/redacted context, strict structured response validation, evidence-tied explanations, corpus evaluation, provider-off behavior.

**Exit:** useful context without unsupported claims, secret leakage, or hidden provenance.

## Phase 4 — Approved remediation and verification

Show minimal diffs; require per-patch approval; apply within root; run originating scanner/relevant tests; record results and rollback guidance. Never commit/push automatically.

**Exit:** approval cannot be bypassed by repository content; failure is surfaced.

## Phase 5 — Integrations and release hardening

Add SARIF, more ecosystems, optional DAST for allowlisted owned targets, packaging, performance, signed release, supply-chain review, privacy docs, vulnerability reporting, and independent security review.

**Release gate:** reviewed threat model, permissions, data flow, tests, and known false positive/negative behavior.
