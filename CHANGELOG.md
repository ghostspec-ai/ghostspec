# Changelog

All notable changes to `ghostspec` are documented in this file.

## [0.1.0] — Unreleased

Initial public open-source release (`MIT`, Python 3.11+, zero third-party runtime dependencies).

### Added
- **Zero-dependency CLI (`ghostspec`):** `fetch`, `validate`, `scrub`, `extract-signals`, `compile-brief`, `run-sandboxed`, `verify`, `render`, and `publish-static`.
- **Canonical JSON schema (`schemas/ghostspec-v0.1.schema.json` & `schemas/SPEC.md`):** 50 KB strict UTF-8 JSON, Unicode hygiene (blocking unassigned `Cn` code points and noncharacters), entity hoisting, single-call and bounded multi-step sequence fixtures, loopback services, scoped mocks, conditional interfaces, and 11 package ecosystems.
- **Recipient-controlled OS sandboxing (`run-sandboxed`):** macOS Seatbelt (`/usr/bin/sandbox-exec`) and Linux `bubblewrap` (`/usr/bin/bwrap`) + native `x86_64`/`aarch64` seccomp-BPF with descriptor-pinned `--stage` input copying, stripped guest environment, default-deny `$HOME`, grant-approval SHA binding, and process-group `--timeout`.
- **Offline deterministic trace grader (`verify`) & local privacy scrubber (`scrub`, `extract-signals`):** zero-read counts-only extraction default, local secret/PII/internal-host detection + 30-second Privacy Audit Card, and offline fixture verification without executing spec code.
- **Static share bundles (`publish-static`):** offline HTML bundles with strict SHA-256 CSP, zero JavaScript, and zero external requests.
- **Agent Skills & plugin manifests (`skills/`):** `ghostspec-discover`, `ghostspec-extract`, and `ghostspec-adopt`, plus manifests for Claude Code, Codex, and plugin-compatible harnesses.
