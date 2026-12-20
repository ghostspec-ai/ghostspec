# Ghostspec Format & Deterministic Security Contract

**Package:** `ghostspec` `v0.1.0` · **Canonical Schema (`schema_version: "0.1"`):** [ghostspec-v0.1.schema.json](ghostspec-v0.1.schema.json)

## Core Invariants

1. **50,000 bytes (50 KB) single-file core:** Strict UTF-8 JSON (`schema_version: "0.1"`), 2–64 char lowercase slug `id` (`^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$`, allowing 2-char CLI IDs like `hl`, `jq`, `rg`, `fd`), zero executable code, zero duplicate keys, zero non-finite floats, zero lone surrogates, invisible Unicode formatting chars, or unassigned (`Cn` / noncharacter) code points, and fail-closed entity hoisting.
2. **Recipient-owned build isolation:** `manifest.app_runtime_requirements` describes only what the *built* app needs. Build containment (`$HOME` read denial, `0700` dirs, stripped env, offline network deny, descriptor-pinned `--stage` with OpenSSL X.509 CA verification exclusively for `certifi/cacert.pem`) is enforced solely by `ghostspec run-sandboxed`.
3. **One component per spec:** Multi-app monorepos publish separate self-contained specs—never a CLI-resolved dependency graph.
4. **Untrusted discovery & hash-pinned ingress:** Published specs (`ghostspec.ai` or commit-SHA-pinned `https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/<slug>.ghostspec.json`) are fetched via `ghostspec fetch <url> --sha256 <hex> -o <file>` (redirect-refusing, 50,000 bytes (50 KB) cap, cookie-free, never parses JSON) before running offline-first `ghostspec validate`.

## Capabilities

- **Single-call & bounded sequence fixtures:** Single-call (`exact_bytes`, `exact_json`, `subset_json`, `unordered_json`) or `1..12` step sequences (`reset: "fresh"`, `op`, `input`, `inject`, `bind`, `expect` key/index selectors), structured `must_not_happen` (`absent_key`, `differs_from`, `calls_to: count=0`), and `evidence` provenance (`original_run` | `contract_derived` | `unspecified`).
- **Offline trace grader (`ghostspec verify`):** Grades bounded observation traces (`<= 2 MiB`) deterministically against active fixtures and `skipped_by_choice` without executing spec code.
- **Loopback services, scoped mocks & conditional interfaces:** `loopback_only` + `manifest.local_services[]`, `service:<id>` refs, tagged-union `mocks` (`domain`, `service`, `cli`), and conditional `workflow.ui_or_interface` / fixture `applies_when` tied to closed `adaptation_slots` (with at least 2 unconditional fixtures).
- **11 package ecosystems & separated evidence:** `npm`, `pypi`, `cargo`, `go`, `system_cli`, `spm`, `homebrew`, `rubygems`, `maven`, `nuget`, `composer` + `OSV.dev` with separated `identity_status`, `advisory_status`, and `policy_result` (exit `3` on incomplete `--online` checks).
- **Privacy-first extraction & scrubbing:** `extract-signals` defaults to zero-read `counts_only` (opt-in `--include-excerpts`). `scrub` intentionally flags bare filenames whose extensions are real ICANN gTLDs (such as `.xyz`) as defense-in-depth—use neutral synthetic names (`sample.txt`, `example.com`).
