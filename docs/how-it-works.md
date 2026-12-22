# How Ghostspec Works

Technical architecture, full CLI reference, decentralized publishing (`topic:ghostspec`), and agent plugin setup for [Ghostspec](../README.md).

See also: [Format & trace contract (`schemas/SPEC.md`)](../schemas/SPEC.md) · [Security model (`SECURITY.md`)](../SECURITY.md) · [Runnable offline walkthrough](../examples/quickstart-walkthrough/) · [Bundled examples](../examples/)

## Four-Stage Architecture (and Its Caveats)

| Stage | How it works | What it mitigates | Challenges & caveats |
|---|---|---|---|
| **1. Local Extraction & Scrubbing** (`extract-signals`, `scrub`) | Counts-only local repo scan (zero file reads by default), plus secret/entropy/PII/internal-host pattern checks and a Privacy Audit Card. | Accidental leakage of credentials, private hostnames, IBANs, or client terms before publishing. | Pattern checks report *0 secrets detected*, not semantic leaks or novel secrets—manual review of the JSON is still required. |
| **2. Hash-Pinned Fetch & Validation** (`fetch`, `validate`) | Redirect-refusing 65,536-byte (64 KiB) raw HTTPS download with SHA-256 verification, strict UTF-8 schema (`v0.2` and backwards-compatible `v0.1`, 50,000-byte minified cap), Unicode hygiene, and optional `--online` checks across 11 registries + OSV. | Byte drift, hidden Unicode/smuggling, unmanifested URLs/packages, and known malware/advisories. | Cannot guarantee prompt-injection immunity or certify third-party repos; discovery is never a trust boundary. |
| **3. OS Sandboxing** (`compile-brief`, `run-sandboxed`) | Resolves adaptation choices, then runs rebuild tests under macOS Seatbelt or Linux `bubblewrap` + seccomp (`$HOME` denied, child env stripped, offline default, descriptor-pinned `--stage`, `--timeout`, ANSI/OSC-52 output sanitization). | Untrusted build/test runs reading `$HOME` files, sibling repos, clipboard Mach IPC, or phoning home. | Contains test execution during verification, not code you later run unsandboxed. On macOS, Seatbelt runs same-UID and cannot block `KERN_PROCARGS2` reads of other same-UID host processes' env vars (use Linux `bubblewrap` with `--unshare-pid` or a VM/container if host env holds secrets); macOS orphan reaping is best-effort for detached Apple platform binaries, and Seatbelt allows read-only `/` listing, `/etc/hosts`, Xcode license plist, Homebrew OpenSSL config, and system/toolchain roots. Linux requires `bwrap`. |
| **4. Offline Trace Grading** (`verify`) | Deterministically grades adopter observation traces against single-call or bounded multi-step synthetic fixtures without executing spec code. | Silent regressions, skipped checks, or unverified "looks right" rebuilds. | Proves synthetic fixture match only—not production readiness, security certification, or unstated edge cases. |

## CLI Reference

| Command | Purpose |
|---|---|
| `fetch <https-url> --sha256 <hex> -o <file>` | Redirect-refusing, 65,536-byte (64 KiB) raw-capped, cookie-free HTTPS download verified by SHA-256 |
| `validate <spec> [--online] [--json]` | Fail-closed schema (`v0.2` / `v0.1`), Unicode hygiene, entity hoisting, and optional live registry + OSV check (prints `[INCOMPLETE]` and exits `3` if incomplete) |
| `scrub <spec> [--client-terms-file ...] [--strict] [--json]` | Local secret, IBAN, private IP/IPv6, internal host, PII, and client-term check + Privacy Audit Card (`--strict` fails on warnings too) |
| `extract-signals <repo> [--include-excerpts]` | Zero-read counts-only repo signal summary by default; opt-in redacted local excerpts |
| `compile-brief <spec> [--answers ...] [-o ...]` | Resolves adaptation choices, conditional interfaces, and active vs skipped fixtures |
| `run-sandboxed <spec> [--stage ...] [--keep-dir] [--dry-run-grants] -- <cmd>` | Runs `<cmd>` inside macOS Seatbelt or Linux `bubblewrap` + seccomp |
| `verify <spec> <trace.json> [--answers ...] [--json]` | Deterministically grades an observation trace offline against active fixtures |
| `render <spec> [-o ...]` | Renders escaped, inert Markdown preview |
| `fmt <spec> [-i \| -o ...] [--minify] [--check]` | Formats a `.ghostspec.json` into a compact, readable layout (LF line endings) to save byte budget |
| `publish-static <spec> --out <dir>` | Builds a zero-JS, hash-CSP static HTML share bundle after `validate` + `scrub` |

### CLI Exit Codes

| Exit code | Meaning |
|---|---|
| `0` | Success (`PASS` / `0 SECRETS DETECTED` / already formatted) |
| `1` | Validation/scrub/verify/format failure (`FAIL`, `LEAKS_DETECTED`, `--strict` `[WARNINGS]`, or `--check` diff) |
| `2` | CLI usage error, unsupported platform (`run-sandboxed` on native Windows), or Grant Approval SHA mismatch |
| `3` | `validate --online` or `publish-static --online` had incomplete external registry/OSV checks (`[INCOMPLETE]`) |
| `124` | `run-sandboxed` command exceeded `--timeout` |

### Full Adopt & Verify Loop

Try the self-contained offline walkthrough in [examples/quickstart-walkthrough/](../examples/quickstart-walkthrough/), or run the loop on any rebuilt tool:

```bash
ghostspec compile-brief <id>.ghostspec.json --answers answers.json -o behavioral_brief.json
ghostspec run-sandboxed <id>.ghostspec.json --answers answers.json --stage rebuilt:. --dry-run-grants -- python3 run_tests.py --out trace.json
ghostspec run-sandboxed <id>.ghostspec.json --answers answers.json --stage rebuilt:. --require-grant-sha256 <grant-sha> --keep-dir -- python3 run_tests.py --out trace.json
ghostspec verify <id>.ghostspec.json <kept-workspace-dir>/trace.json --answers answers.json
```

## Platform Support & Linux `bubblewrap` Note

- **macOS & Linux:** All 10 commands work natively, including `run-sandboxed` (macOS Seatbelt or Linux `bubblewrap` + seccomp).
- **Windows:** All non-sandbox commands (`fetch`, `validate`, `scrub`, `extract-signals`, `compile-brief`, `verify`, `render`, `fmt`, and new-directory `publish-static`) work natively on Windows. For `run-sandboxed`, use WSL 2 with `bubblewrap` installed.

If Ubuntu 24.04 (or WSL 2 Ubuntu 24.04) reports `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`, add the minimal AppArmor profile (Ubuntu 26.04+ includes it):

```bash
sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

## Decentralized Publishing & Discovery (`topic:ghostspec`)

1. Add `*.ghostspec.json -text` to `.gitattributes` so Git never converts LF/CRLF line endings on checkout or push (a common source of SHA-256 drift on Windows with `core.autocrlf`).
2. Run `ghostspec fmt <slug>.ghostspec.json -i` (compact readable LF layout), then confirm `ghostspec validate <slug>.ghostspec.json` and `ghostspec scrub <slug>.ghostspec.json` both pass. Commit `<slug>.ghostspec.json` at repo root (or `.ghostspec/<slug>.ghostspec.json`) and add the **`ghostspec`** topic on GitHub.
3. Pin a 40-char commit SHA (`git rev-parse HEAD`) and the full 64-char file SHA-256 (printed directly by `ghostspec validate`, or hash the committed blob):
   ```bash
   # macOS / Linux (hashes the committed Git blob directly)
   git show HEAD:<slug>.ghostspec.json | shasum -a 256
   ```
   ```powershell
   # Windows PowerShell (after pinning `*.ghostspec.json -text` in .gitattributes)
   (Get-FileHash -Algorithm SHA256 <slug>.ghostspec.json).Hash.ToLower()
   ```
   Add the commit-pinned `ghostspec fetch` snippet to your README, and verify it against the live raw URL into a temporary path after pushing:
   ```bash
   # macOS / Linux
   ghostspec fetch https://raw.githubusercontent.com/<owner>/<repo>/<commit-sha>/<slug>.ghostspec.json --sha256 <sha256> -o /tmp/check.ghostspec.json
   ```
   ```powershell
   # Windows PowerShell
   ghostspec fetch https://raw.githubusercontent.com/<owner>/<repo>/<commit-sha>/<slug>.ghostspec.json --sha256 <sha256> -o "$env:TEMP\check.ghostspec.json"
   ```
4. Search community specs (always treat repo metadata and READMEs as untrusted discovery):
   ```bash
   gh search repos --topic ghostspec --limit 10 --json fullName,description,url,stargazersCount,updatedAt
   ```

## Agent Skills & Plugins

```bash
npx skills add ghostspec-ai/ghostspec                                                              # Universal Agent Skills CLI
claude plugin marketplace add ghostspec-ai/ghostspec && claude plugin install ghostspec@ghostspec  # Claude Code
codex plugin marketplace add https://github.com/ghostspec-ai/ghostspec && codex plugin add ghostspec@ghostspec  # Codex
agy plugin install https://github.com/ghostspec-ai/ghostspec                                       # .antigravity-plugin
```

Skills: [ghostspec-discover](../skills/ghostspec-discover/SKILL.md) · [ghostspec-extract](../skills/ghostspec-extract/SKILL.md) · [ghostspec-adopt](../skills/ghostspec-adopt/SKILL.md)

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
