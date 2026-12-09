# Project Safety

**AI Security Guardian — Build Secure. Verify Everything.**

I started Project Safety to make security part of AI-assisted software development: give secure-by-design guidance, run evidence-based repository audits, explain results with AI, and keep fixes under human control.

> Initial product specification and MVP scaffold. It is not a certified security product and a clean scan does not prove a project secure.

## Product model

1. Portable agent **Skill** guides planning, coding, and review.
2. **Deterministic scanners** inspect the actual repository; a model is not a scanner.
3. Optional **AI analysis** explains scanner evidence and code context.
4. **Human approval** is required before any proposed patch is applied.
5. **Verification** reruns relevant checks and reports the outcome.

## Project map

```text
README.md                 Project overview and status
SPEC.md                   Product and technical specification
ROADMAP.md                Staged delivery plan
docs/threat-model.md      Assets, trust boundaries, abuse cases
skills/ai-security-guardian/SKILL.md  Portable agent instructions
schemas/finding.schema.json          Normalized finding format
config/guardian.example.toml         Safe-default configuration example
src/guardian/             Read-only starter CLI and extension points
.github/workflows/        CI template; no scanner is enabled yet
```

## Quick start

Python 3.11+ is required. From a clone:

```sh
python -m pip install .
guardian --help
guardian plan .
```

`plan` only inventories files under the selected repository root. It does not run scanners, execute repository code, install scanner tools, access the network, or change files.

## Implemented vs planned

**Present:** product/technical specification, coverage model, threat model, Skill package and secure-coding reference, example config, finding JSON Schema, small read-only CLI, CI notice template, and roadmap.

**Planned:** scanner adapters and real audit execution, continuous diff/baseline checks, AI provider, reports, approval UX, patch application, and verification orchestration. This is a Git-ready project foundation, not yet a functioning security scanner. No scanner or AI analysis is implemented.

## Use and feedback

This project is released under the MIT License. If it is useful to you, give the repository a **star** on GitHub. Stars are GitHub's lightweight appreciation signal; please use Issues for bugs and feature requests, or Discussions for general feedback once that feature is enabled on the repository.

The security contact is listed in `SECURITY.md`. Do not put API keys, credentials, or private vulnerability reports in public Issues. This initial release is a project foundation, not yet a functioning security scanner.

See [SPEC.md](SPEC.md) and [ROADMAP.md](ROADMAP.md).
