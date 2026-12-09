# Project Safety

**AI Security Guardian — Build Secure. Verify Everything.**

I started Project Safety to make security part of AI-assisted software development: give secure-by-design guidance, run evidence-based repository audits, explain results with AI, and keep fixes under human control.

> Early MVP software. A clean scan does not prove a project secure.

## What it does

- `guardian plan` inventories repository files without executing code.
- `guardian scan` runs selected installed scanners and creates normalized JSON or Markdown reports.
- The included Skill guides the AI coding agent already being used; no separate AI API key or API billing is part of the Skill.
- Missing tools, skipped network checks, and scanner errors remain visible in the report.

## Quick start

Python 3.11+ is required. Install Project Safety:

```sh
python -m pip install .
guardian --help
guardian plan .
```

Install the scanner tools you want separately. Project Safety does not download or install scanner tools:

```sh
guardian scan . --scanner gitleaks --scanner checkov --format markdown --output security-report.md
guardian scan . --scanner osv --allow-network --format json --output security-report.json
guardian scan . --scanner semgrep --allow-network
```

Gitleaks and Checkov run locally. OSV-Scanner needs network access for advisory queries unless an offline database is configured. The example Semgrep ruleset is remote. Inspect each scanner's own behavior and terms. Use `--allow-network` only when you intend to permit network access.

Exit codes: `0` no findings reported, `1` findings reported, `2` scan error or incomplete scan. A clean scan is not proof of security.

## Use the Skill with an AI coding agent

Add `skills/ai-security-guardian/SKILL.md` to an agent that supports the Agent Skills convention. The Skill provides secure-by-design prompts, audit coverage, evidence standards, and approval boundaries. It uses the model/session supplied by that agent; this project does not call an AI API or require an API key. Scanner commands run on the user's own computer only when the user or agent explicitly runs them and the tools are installed. The Skill itself is guidance and cannot grant terminal permissions or enforce OS access controls.

## Project map

- `SPEC.md` — product and technical specification
- `ROADMAP.md` — delivery stages and remaining work
- `docs/threat-model.md` — assets, trust boundaries, and abuse cases
- `skills/ai-security-guardian/SKILL.md` — portable secure-coding guidance for AI agents
- `schemas/finding.schema.json` — normalized finding format
- `config/guardian.example.toml` — safe-default scanner configuration
- `src/guardian/` — optional local scanner CLI and report generation

## Implemented and planned

**Implemented:** portable Agent Skill; read-only inventory; optional local adapters for Gitleaks, OSV-Scanner, Semgrep, and Checkov; explicit network gates for OSV and remote Semgrep rules; bounded scanner output and runtime; normalized JSON/Markdown reports. The Skill uses the AI agent already hosting it; there is no API integration.

**Planned:** changed-file and baseline checks, CI integration, pinned scanner versions, evaluation fixtures, human-approved patch proposals, patch application, and post-fix verification. The scanner executables are separate dependencies and must be installed by the user.

## Use and feedback

This project is released under the MIT License. If it is useful, give the repository a star. Use GitHub Issues for bugs and feature requests. Do not put API keys, credentials, or private vulnerability reports in public Issues. The security contact is listed in `SECURITY.md`.

See [SPEC.md](SPEC.md) and [ROADMAP.md](ROADMAP.md).
