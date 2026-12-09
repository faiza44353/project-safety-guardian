# Contributing

Preserve the invariants in `SPEC.md` and `docs/threat-model.md`.

Before proposing a change:

1. Describe the threat or user workflow addressed.
2. Keep repository content and scanner output untrusted; do not add shell interpolation.
3. Document network access, provider data flow, permissions, and dependencies.
4. Add sanitized fixtures/tests for parser, path, redaction, or approval behavior affected.
5. Update Skill guidance and coverage claims when behavior changes.

Do not include real credentials, private source snippets, or exploit payloads targeting unauthorized systems. Report security issues according to `SECURITY.md`.
