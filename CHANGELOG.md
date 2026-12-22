# Changelog

All notable changes to `ghostspec` are documented in this file.

## [0.2.2] — Unreleased

Hardening, contract parity, and macOS toolchain compatibility release addressing findings from blind audits of `v0.2.1`.

### Security & Sandbox Hardening
- **Honest macOS Seatbelt boundaries, toolchain fixes & terminal sanitization (`sandbox.py`, `README.md`, `docs/how-it-works.md`):** Documented macOS Seatbelt's same-UID `KERN_PROCARGS2` limitation accurately (recommending Linux `bubblewrap` `--unshare-pid` or a VM/container when host env vars hold secrets), best-effort orphan reaping for detached Apple platform binaries, and read-only runtime roots. Allowed read-only `/Library/Preferences/com.apple.dt.Xcode.plist` (unblocking `/usr/bin/python3`, `git`, `cc`, `make`) and `/opt/homebrew/etc/openssl@*` (unblocking Homebrew `node` while keeping the rest of `/opt/homebrew/etc` denied). Auto-falls back to non-`$HOME` system/Homebrew Python3 when `sys.executable` lives under `$HOME` (e.g. `uv`), fails closed with exit `2` on explicit `$HOME` command executables, and strips ANSI CSI/OSC (including OSC-52 clipboard-injection) sequences from sandboxed child output.
- **`scrub`, URL, Markdown & `git` hardening (`scrubber.py`, `validator.py`, `share.py`, `cli.py`, `fetch.py`):** Fixed `\b` anchor misses next to `_` (`github_token=`, `client_secret=`, `api_key=`, `access_token=`), extended credential-bearing URL detection to common DSN schemes (`postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`, `amqp://`, `amqps://`, `ftp://`, `sftp://`), added GitLab PAT (`glpat-`), npm token (`npm_`), PGP private key block, 32+ hex key-field, and mod-97 spaced-IBAN detection as `BLOCK`. Removed leading `\b` on `URL_RE`/`ANY_URL_RE`/`_MD_SCHEME_RE` so prefixed URLs like `1https://...` are caught and neutralized. Escaped leading Markdown block syntax (`#`, `-`, `+`, ordered lists) in `escape_md()`. Hardened every `git` call in `extract-signals` with `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`. Replaced `[CLEAN]` CLI label with `[0 SECRETS DETECTED]` (and `[WARNINGS]` on `--strict` exit `1`), surfaced scrub warnings on `publish-static`, and unwrapped `ip.ipv4_mapped` in `fetch.py` so `::ffff:100.64.0.1` is blocked.

### Correctness, Contract Parity & Hygiene
- **Formatter & validator/verifier parity (`cli.py`, `validator.py`, `verify.py`, `schemas/trace.v1.schema.json`):** `ghostspec fmt` now guards the 64 KiB raw cap (falling back to compact minified if pretty-printing overflows while minified fits, or refusing to write with exit `1`) and preserves `v0.1` float tokens like `3e0` (`3.0`). Enforced `len(input) + len(inject) <= 64` in `validator.py`, expanded `domain:<host>` counter keys to 253-char hosts (`260` chars total) in `verify.py` & `trace.v1.schema.json`, rejected non-object/`null` trace case entries (including inactive conditional fixtures), counted `prose_negatives_manual_total` across all active fixtures, computed `local_status` before online findings, fixed extreme-exponent error wording, included `\t` in `WHITESPACE_INFLATION`, and made `compile-brief`/`render` stdout UTF-8 safe on non-UTF-8 locales (Windows CP1252).
- **Examples, walkthrough & Windows CI:** Hardened `examples/quickstart-walkthrough/rebuilt/csv_totals.py` to raise `ValueError` on malformed inputs, removed `examples/browser-auth-token-service.ghostspec.json`, formatted all bundled examples to pass `ghostspec fmt --check`, and expanded `test-windows` CI to run the full Windows-compatible test suite.

## [0.2.1] — 2026-12-22

Security hardening and correctness release addressing all verified findings from multi-model adversarial audits.

### Security & Sandbox Hardening
- **macOS Seatbelt `(deny default)` + orphan process reaper (`sandbox.py`):** Rewrote `generate_seatbelt_profile` from `(allow default)` to strict `(deny default)`, blocking clipboard Mach IPC (`com.apple.pasteboard` / `pbpaste`), external process signaling (`kill`), `/dev/ttys*` reads, and `/dev/tty` writes while keeping Python/shell/localhost tests working cleanly. Added verified-ownership macOS teardown survivor reaping (`pgid`/`ppid` + per-run env token) so `fork()->setsid()->fork()` orphans are terminated before workspace cleanup.
- **Sandboxed brief redaction & stronger Grant Approval SHA (`sandbox.py`):** `run-sandboxed` now redacts fixture answer keys (`expected_output`, `expect`, `must_not_happen`) from `workspace/behavioral_brief.json` (`"answer_key_redacted": true`) and binds full command `argv`, `--timeout`, and per-staged-file SHA-256 digests into `Grant Approval SHA`. Added `id_rsa`, `id_ed25519`, `.pfx`, `.netrc`, `credentials.json`, and `secrets.env` to the `--stage` sensitive-file denylist.
- **`fetch` & `scrub` hardening (`validator.py`, `fetch.py`, `scrubber.py`, `cli.py`):** Disabled ambient proxy env vars via `ProxyHandler({})` in `_NO_REDIRECT_OPENER`, added pre-connect DNS private/loopback/link-local/CGNAT IP refusal in `fetch`, aligned scoped npm `@` quoting, made `IBAN_RE` case-insensitive, added AWS Secret Access Key detection, and added `ghostspec scrub --strict`.

### Correctness, Schemas & Docs
- **Exact `Decimal` preservation (`validator.py`, `verify.py`, `share.py`, `cli.py`):** JSON numbers are now parsed with `parse_float=Decimal` and serialized verbatim via `dumps_json_exact`, preventing precision drift on high-precision decimals (e.g. `100000000000000.01` vs `.02`) across `validate`, `fmt`, and `verify`.
- **Unified validator/verifier limits (`validator.py`, `verify.py`):** Shared `MAX_SEQUENCE_DATA_ITEMS = 128` (fixing `verify`'s 64-item mismatch) and `MAX_UNORDERED_JSON_ITEMS = 256` (now also enforced by `validate`).
- **Trace & receipt schemas + runnable walkthrough (`schemas/`, `examples/quickstart-walkthrough/`):** Added `schemas/trace.v1.schema.json`, `schemas/verify-receipt.v1.schema.json`, documented trace/receipt formats in `schemas/SPEC.md`, and shipped a zero-dependency offline walkthrough.
- **Clearer CLI & static share UX (`cli.py`, `share.py`, `docs/`):** `validate --online` now prints `[INCOMPLETE]` on exit `3`; `verify` reports manual prose negative counts and warns when `spec_sha256` is omitted from `trace.json`; `publish-static` writes `<spec_id>.md` instead of `SPEC.md`, displays shared raw/minified byte limits, and ships a non-chained adoption snippet.

## [0.2.0] — 2026-12-21

First-adopter release adding full native Windows support (all non-sandbox commands), the `v0.2` schema (100% backwards-compatible with `v0.1` specs), `ghostspec fmt`, split 64 KiB raw / 50 KB minified byte caps, full SHA-256 output, and expanded spec & publishing docs.

### Added
- **Full native Windows support (`#1`, `#2`, `#3`, `#5`):** Lazy `pwd` import in `sandbox.py`, safe Windows atomic output paths in `_fs.py` and `share.py` (rejecting symlinks, NTFS junctions/reparse points, UNC/device paths, and reserved names while keeping POSIX descriptor-pinned paths untouched), native Windows repo walker and trusted `git.exe` bounded runner in `extract-signals`, `O_BINARY` + reparse-point-safe `read_bounded` in `verify`/`validate`, OS classifiers in `pyproject.toml`, and a `test-windows` (`windows-latest`) GitHub Actions CI job. `run-sandboxed` exits cleanly on Windows with a WSL 2 `bubblewrap` message.
- **`v0.2` Schema (`schemas/ghostspec-v0.2.schema.json`, 100% backwards-compatible with `v0.1`):**
  - **Finite decimals in sequence fixture `Data` (`#7`):** Sequence `Data` scalars accept finite JSON numbers within `[-2^53+1, 2^53-1]` (e.g., `3.5`), graded with exact normalized `Decimal` equality across stacks (`3 == 3.0`, `-0.0 == 0.0`, zero `bool`/`int` coercion, `NaN`/`Infinity` forbidden). `v0.1` specs retain strict integer-only sequence `Data` and strict `int != float` checks.
  - **Clearer `must_not_happen` forms (`#9`):** Added canonical `forbidden_key` and `forbidden_value` alongside existing `absent_key`, `differs_from`, and `calls_to` (plus a full pass/fail semantics table in `schemas/SPEC.md`).
  - **Optional `values` enum array on `workflow.data_model[].fields[]` (`#12`):** Supports `1..25` enum strings (`1..60` chars each), rendered in `render` and `publish-static`.
- **`ghostspec fmt` & split 64 KiB raw / 50 KB minified cap (`#6`):** Added compact-but-readable LF JSON formatter (`ghostspec fmt <spec> [-i | -o ...] [--minify] [--check]`). Raised raw transport cap to `65,536` bytes (64 KiB) while enforcing the `50,000`-byte (50 KB) cap on canonical minified UTF-8 JSON; `validate` reports both raw and minified sizes.

### Changed & Fixed
- **Accurate oversized file reporting & full SHA-256 on `validate` (`#4`, `#11`):** `validate` now reports actual file size and exact overage bytes on `SIZE_EXCEEDED`, never truncates sentinel values like `UNHASHED_OVERSIZED`, and prints the full 64-character SHA-256 directly on `PASS` for copy-paste into READMEs and `fetch --sha256`.
- **Specification & publishing docs (`#5`, `#8`, `#9`, `#10`):** Defined `evidence` provenance values (`original_run`, `contract_derived`, `unspecified`) and exact `must_not_happen` semantics in `schemas/SPEC.md`; updated `docs/how-it-works.md` and `skills/ghostspec-extract/SKILL.md` to recommend `.gitattributes` (`*.ghostspec.json -text`), committed-blob hashing, PowerShell `Get-FileHash`, and live raw-URL verification.

## [0.1.0] — 2026-12-20

Initial public open-source release (`MIT`, Python 3.11+, zero third-party runtime dependencies).

### Added
- **Zero-dependency CLI (`ghostspec`):** `fetch`, `validate`, `scrub`, `extract-signals`, `compile-brief`, `run-sandboxed`, `verify`, `render`, and `publish-static`.
- **Canonical JSON schema (`schemas/ghostspec-v0.1.schema.json` & `schemas/SPEC.md`):** 50 KB strict UTF-8 JSON, Unicode hygiene (blocking unassigned `Cn` code points and noncharacters), entity hoisting, single-call and bounded multi-step sequence fixtures, loopback services, scoped mocks, conditional interfaces, and 11 package ecosystems.
- **Recipient-controlled OS sandboxing (`run-sandboxed`):** macOS Seatbelt (`/usr/bin/sandbox-exec`) and Linux `bubblewrap` (`/usr/bin/bwrap`) + native `x86_64`/`aarch64` seccomp-BPF with descriptor-pinned `--stage` input copying, stripped guest environment, default-deny `$HOME`, grant-approval SHA binding, and process-group `--timeout`.
- **Offline deterministic trace grader (`verify`) & local privacy scrubber (`scrub`, `extract-signals`):** zero-read counts-only extraction default, local secret/PII/internal-host detection + 30-second Privacy Audit Card, and offline fixture verification without executing spec code.
- **Static share bundles (`publish-static`):** offline HTML bundles with strict SHA-256 CSP, zero JavaScript, and zero external requests.
- **Agent Skills & plugin manifests (`skills/`):** `ghostspec-discover`, `ghostspec-extract`, and `ghostspec-adopt`, plus manifests for Claude Code, Codex, and plugin-compatible harnesses.
