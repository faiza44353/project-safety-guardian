# MVP Roadmap

## Phase 0 — Foundation (complete)

- [x] Product direction, threat model, Skill conventions, schema, config, CLI foundation

## Phase 1 — Local audit (initial implementation)

- [x] Add optional Gitleaks, OSV-Scanner, Semgrep, and Checkov adapters
- [x] Normalize findings and generate JSON/Markdown reports
- [x] Make network access explicit for OSV and remote Semgrep rules
- [x] Add bounded execution/output and clear missing-tool/error states
- [x] Add sanitized adapter and redaction tests
- [ ] Validate supported versions and malformed/oversized process behavior

## Phase 2 — Change checks and GitHub CI

- [ ] Add changed-file and manifest context, stable baselines, expiring suppressions
- [x] Add SHA-pinned read-only GitHub Actions for parser tests and Semgrep/Checkov PR scans
- [ ] Add Gitleaks/OSV-Scanner CI scans, report artifacts, and PR summaries

## Phase 3 — Skill and host-agent support

- [x] Provide secure-coding guidance through the portable Agent Skill; it uses the host agent's existing model/session without a separate API integration
- [ ] Validate Skill discovery and behavior on target coding agents

## Phase 4 — Approved remediation and verification

- [ ] Show minimal patch proposals and require per-patch human approval
- [ ] Apply approved patches only within the selected repository root
- [ ] Rerun originating scanners and relevant tests; record verification status

## Phase 5 — Release hardening

- [ ] Add SARIF, more language/ecosystem coverage, privacy docs, and independent security review
- [ ] Assess packaging, signed releases, and supply-chain controls

Release readiness requires reviewed threat model, permissions, host-agent data handling, scanner behavior, tests, and known false-positive/negative limits.
