# Secure Coding Review Reference

Use applicable prompts; this checklist does not guarantee coverage.

## Web and API

- Validate at trust boundaries with allowlists and size limits; encode output for its context.
- Use parameterized queries; avoid dynamic evaluation, unsafe deserialization, and paths built from untrusted input.
- Enforce authorization server-side for each object/action; never rely on hidden UI controls.
- Protect cookie-authenticated state changes from CSRF; set Secure, HttpOnly, SameSite cookies; rotate/expire sessions.
- Rate-limit sensitive endpoints; avoid stack traces or sensitive distinctions in errors.
- Restrict CORS; verify webhook signatures and replay protections.

## Authentication and data

- Use established password hashing/auth libraries; never store plaintext passwords or tokens.
- Minimize sensitive data collection, access, retention, and logging; protect traffic and stored secrets.
- Enforce tenant/user scoping at query boundaries; avoid mass assignment and insecure direct object references.
- Use least-privilege database identities and test row-level policies.

## Dependencies, secrets, deployment

- Review lockfiles and transitive dependency alerts; update through a controlled process.
- Never commit secrets; use managed injection and rotate exposed credentials.
- Use least-privilege runtime identities, restrictive network exposure, and secure container defaults.
- Review CI permissions, fork PR handling, action pinning, artifacts, and deployment approvals.

## AI/LLM applications

- Treat model output and retrieved content as untrusted; validate against schemas before use.
- Keep authorization/policy in deterministic code; prompts are not access control.
- Restrict tools and validate every call server-side.
- Separate instructions from retrieved/user content; test indirect injection and exfiltration paths.
- Avoid sending secrets or unnecessary personal data to providers; disclose retention/logging.
- Require human approval for consequential external actions; fail safely when providers fail.

For each finding state source evidence, affected trust boundary, exploit preconditions, impact, confidence, minimal fix, and verification. Label uncertain observations as hypotheses; never claim unchecked categories are clear.
