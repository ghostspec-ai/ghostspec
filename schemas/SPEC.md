# Ghostspec Format & Deterministic Security Contract

**Package:** `ghostspec` `v0.2.1` · **Canonical Schemas:** [ghostspec-v0.2.schema.json](ghostspec-v0.2.schema.json) (`schema_version: "0.2"`, recommended) & [ghostspec-v0.1.schema.json](ghostspec-v0.1.schema.json) (`schema_version: "0.1"`, fully supported for backwards compatibility) · **Trace & Receipt Schemas:** [trace.v1.schema.json](trace.v1.schema.json) · [verify-receipt.v1.schema.json](verify-receipt.v1.schema.json)

## Core Invariants

1. **Compact single-file core (`50,000` bytes minified / `65,536` bytes raw):** In `ghostspec 0.2.0+`, `fetch` and `validate` enforce a `65,536`-byte (64 KiB) raw UTF-8 transport cap before parsing and a `50,000`-byte (50 KB) canonical minified JSON content cap (`validate` reports both raw and minified sizes; use `ghostspec fmt <spec> -i` for a compact, readable LF layout). *(Note: `ghostspec 0.1.0` clients enforced `50,000` raw bytes including whitespace.)* Strict UTF-8 JSON, 2–64 char lowercase slug `id` (`^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$`, allowing 2-char CLI IDs like `hl`, `jq`, `rg`, `fd`), zero executable code, zero duplicate keys, zero non-finite floats, zero lone surrogates, invisible Unicode formatting chars, or unassigned (`Cn` / noncharacter) code points, and fail-closed entity hoisting.
2. **Recipient-owned build isolation:** `manifest.app_runtime_requirements` describes only what the *built* app needs. Build containment (`$HOME` read denial, `0700` dirs, stripped env, offline network deny, descriptor-pinned `--stage` with OpenSSL X.509 CA verification exclusively for `certifi/cacert.pem`) is enforced solely by `ghostspec run-sandboxed`.
3. **One component per spec:** Multi-app monorepos publish separate self-contained specs—never a CLI-resolved dependency graph.
4. **Untrusted discovery & hash-pinned ingress:** Published specs (`ghostspec.ai` or commit-SHA-pinned `https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/<slug>.ghostspec.json`) are fetched via `ghostspec fetch <url> --sha256 <hex> -o <file>` (redirect-refusing, 65,536-byte raw cap, cookie-free, never parses JSON) before running offline-first `ghostspec validate`.

## Capabilities & `v0.1` vs `v0.2`

- **Single-call & bounded sequence fixtures:** Single-call (`exact_bytes`, `exact_json`, `subset_json`, `unordered_json` — arrays in `unordered_json` capped at `256` items in both `validate` and `verify`) or `1..12` step sequences (`reset: "fresh"`, `op`, `input` arrays capped at `128` items in both `validate` and `verify`, `inject`, `bind`, `expect` key/index selectors).
  - **`v0.2` exact decimals:** Sequence `Data` scalars accept `null`, `boolean`, finite JSON numbers in `[-2^53+1, 2^53-1]` (e.g. `3.5`, `100000000000000.01`), and strings up to 240 chars. Numbers are parsed and preserved as exact base-10 `Decimal` tokens across `validate`, `fmt`, and `verify` (normalized equality `3 == 3.0`, `-0.0 == 0.0`, `3.5 == 3.50`, `100000000000000.01 != 100000000000000.02`, zero `bool`/`int` coercion, `NaN`/`Infinity` forbidden).
  - **`v0.1` strict integers:** `schema_version: "0.1"` keeps integers-only in sequence `Data` and strict `int != float` type equality for full backwards compatibility.
- **Data-model fields:** `workflow.data_model[].fields[]` requires `name` (1–60 chars) and `type` (1–60 chars), with optional `invariants` (up to 200 chars). In **`v0.2`**, fields also support optional `values` (`1..25` enum strings, 1–60 chars each).
- **Offline trace grader (`ghostspec verify`):** Grades bounded observation traces (`<= 2 MiB`) deterministically against active fixtures and `skipped_by_choice` without executing spec code.
- **Loopback services, scoped mocks & conditional interfaces:** `loopback_only` + `manifest.local_services[]`, `service:<id>` refs, tagged-union `mocks` (`domain`, `service`, `cli`), and conditional `workflow.ui_or_interface` / fixture `applies_when` tied to closed `adaptation_slots` (with at least 2 unconditional fixtures).
- **11 package ecosystems & separated evidence:** `npm`, `pypi`, `cargo`, `go`, `system_cli`, `spm`, `homebrew`, `rubygems`, `maven`, `nuget`, `composer` + `OSV.dev` with separated `identity_status`, `advisory_status`, and `policy_result` (exit `3` on incomplete `--online` checks).
- **Privacy-first extraction & scrubbing:** `extract-signals` defaults to zero-read `counts_only` (opt-in `--include-excerpts`). `scrub` intentionally flags bare filenames whose extensions are real ICANN gTLDs (such as `.xyz`) as defense-in-depth—use neutral synthetic names (`sample.txt`, `example.com`).

## Fixture `evidence` Values

Every fixture tags its provenance with `evidence`:

- **`original_run`:** Expected output was captured by executing this fixture (or an equivalent call) against the original implementation.
- **`contract_derived`:** Expected output was derived from the original's code, docs, or contract—not captured by running the fixture.
- **`unspecified`:** Provenance is unknown or not recorded.

## `must_not_happen` Semantics

- **Single-call fixtures** take `1..8` prose strings (`3..200` chars). `ghostspec verify` counts them as `prose_negatives_manual` for human review rather than machine-grading them.
- **Sequence fixtures** take `1..8` structured negative assertions graded deterministically by `ghostspec verify` (`forbidden_key` and `forbidden_value` are canonical in `v0.2`; `absent_key` and `differs_from` remain accepted in both `v0.1` and `v0.2`):

| Shape | Passes when | Fails when | Trace requirement |
|---|---|---|---|
| `{"step": N, "parent": [...], "forbidden_key": "k"}` *(or `absent_key`)* | `parent` resolves to a JSON object on step `N` **and** key `"k"` is absent | `parent` is missing/non-object **or** key `"k"` is present | `steps[N-1].response` contains `parent` object |
| `{"step": N, "at": [...], "forbidden_value": X}` *(or `differs_from`)* | `at` resolves on step `N` **and** its value does not equal `X` | `at` is missing **or** its value equals `X` | `steps[N-1].response` contains path `at` |
| `{"calls_to": <target>, "count": 0}` | `observed_calls[<target>]` is present and equals `0` | `observed_calls` or the target key is missing, **or** count is non-zero | `observed_calls` object includes `"domain:<host>"`, `"service:<id>"`, or `"cli:<name>"` |
| Prose string *(single-call fixtures only)* | N/A (human review) | N/A (`prose_negatives_manual` count) | None |

## Observation Trace (`trace.json`) & Verification Receipt Contract

Adopter test runners write a bounded JSON trace (`<= 2 MiB`, `<= 50,000` nodes; schema: [trace.v1.schema.json](trace.v1.schema.json)) graded offline by `ghostspec verify`:

- **Envelope:** `trace_version` (`"0.1"` for `v0.1` specs; `"0.1"` or `"0.2"` for `v0.2` specs), `spec_id`, `adapter` (ASCII label `1..80` chars), `cases` (object mapping active fixture IDs), plus optional `spec_sha256` (recommended — omission emits a warning and sets `spec_sha256_bound: false`) and `resolved_adaptation_choices`.
- **Single-call case (`cases["F-1"]`):** `{"actual_output": <value>, "observed_calls": {"domain:...": 0}}` (`observed_calls` required when mocks are declared).
- **Sequence case (`cases["F-2"]`):** `{"steps": [{"op": "...", "input": <value>, "response": <value>}], "observed_calls": {...}}` (`observed_calls` required when mocks or `calls_to` negatives are declared).
- **Sandboxed brief redaction:** Inside `ghostspec run-sandboxed`, `workspace/behavioral_brief.json` strips `expected_output`, `expect`, and `must_not_happen` (`"answer_key_redacted": true`) so test runners only receive fixture inputs, mocks, and capture bindings.
- **Receipt (`ghostspec verify --json`, schema: [verify-receipt.v1.schema.json](verify-receipt.v1.schema.json)):** Emits `status` (`PASS` | `FAIL`), `spec_id`, `schema_version`, `spec_sha256`, `spec_sha256_bound`, `trace_sha256`, `adapter`, `resolved_adaptation_choices`, `active_count`, `passed_count`, `failed_count`, `prose_negatives_manual_total`, `warnings`, `skipped_by_choice`, and per-fixture `results[]` (or fail-closed error receipt with `error` and `results: []`).
