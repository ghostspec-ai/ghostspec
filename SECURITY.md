# Security Policy

## Supported Versions

Security fixes are released on the latest `0.1.x` release.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report privately via [GitHub Private Vulnerability Reporting](https://github.com/ghostspec-ai/ghostspec/security/advisories/new) with reproduction steps, affected command/version, and impact.

## Scope

- **In scope:** `fetch` (hash-pinned download), `validate` (ingress/schema/Unicode hygiene), `scrub` (local secret/PII detection), `run-sandboxed` (macOS Seatbelt / Linux `bubblewrap` + seccomp containment), `verify` (offline trace grading), and `publish-static` output safety.
- **Out of scope:** LLM prompt-injection behavior outside `ghostspec run-sandboxed` and third-party software rebuilt from specs.
