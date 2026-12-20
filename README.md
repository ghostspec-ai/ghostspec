# Ghostspec

**AI makes it easy to build one-off tools for your own problems. Sharing them shouldn't mean sharing your code.**

Raw code leaks secrets, exposes private logic, locks people into your stack, and leaves you with a support queue. Ghostspec minimizes the downsides of sharing code—turning a working tool into a compact, scrubbed behavioral blueprint and test suite so others can rebuild it with AI and tailor the last 20% to their own setup.

> [!IMPORTANT]
> **Intended use:** Ghostspec is only for sharing tools **you created yourself** (or are authorized to share) that you **want to make accessible to the world**. Do not use it on third-party software, proprietary or client code, or anything you aren't comfortable publishing openly. Always read the generated `.ghostspec.json` before sharing.

Browse community specs at **[ghostspec.ai/explore](https://ghostspec.ai/explore)** (`topic:ghostspec`) or the showcase specs at **[ghostspec.ai](https://ghostspec.ai)**.

## How It Works (and Its Caveats)

| Stage | How it works | What it mitigates | Challenges & caveats |
|---|---|---|---|
| **1. Local Extraction & Scrubbing** (`extract-signals`, `scrub`) | Counts-only local repo scan (zero file reads by default), plus secret/entropy/PII/internal-host pattern checks and a Privacy Audit Card. | Accidental leakage of credentials, private hostnames, IBANs, or client terms before publishing. | Pattern checks report *0 secrets detected*, not semantic leaks or novel secrets—manual review of the JSON is still required. |
| **2. Hash-Pinned Fetch & Validation** (`fetch`, `validate`) | Redirect-refusing 50,000-byte (50 KB) HTTPS download with SHA-256 verification, strict UTF-8 schema (`v0.1`), Unicode hygiene, and optional `--online` checks across 11 registries + OSV. | Byte drift, hidden Unicode/smuggling, unmanifested URLs/packages, and known malware/advisories. | Cannot guarantee prompt-injection immunity or certify third-party repos; discovery is never a trust boundary. |
| **3. OS Sandboxing** (`compile-brief`, `run-sandboxed`) | Resolves adaptation choices, then runs rebuild tests under macOS Seatbelt or Linux `bubblewrap` + seccomp (`$HOME` denied, stripped env, offline default, descriptor-pinned `--stage`, `--timeout`). | Untrusted build/test runs reading host credentials, sibling repos, or phoning home. | Contains test execution during verification, not code you later run unsandboxed; Linux requires `bwrap`. |
| **4. Offline Trace Grading** (`verify`) | Deterministically grades adopter observation traces against single-call or bounded multi-step synthetic fixtures without executing spec code. | Silent regressions, skipped checks, or unverified "looks right" rebuilds. | Proves synthetic fixture match only—not production readiness, security certification, or unstated edge cases. |

## Install

Requires Python 3.11+ (`dependencies = []`, stdlib only).

```bash
uv tool install ghostspec   # or: uvx ghostspec --version  /  pip install ghostspec
```

<details>
<summary>Linux <code>bubblewrap</code> note (Ubuntu 24.04 LTS)</summary>

If Ubuntu 24.04 reports `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`, add the minimal AppArmor profile (Ubuntu 26.04+ includes it):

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

</details>

## Quickstart

```bash
# 1. Fetch a published spec pinned by its exact SHA-256 (or use examples/*.ghostspec.json from a git clone)
ghostspec fetch https://ghostspec.ai/specs/<id>.ghostspec.json --sha256 <sha256> -o <id>.ghostspec.json

# 2. Validate offline, preview, and optionally check public packages online
ghostspec validate <id>.ghostspec.json --online
ghostspec render <id>.ghostspec.json
```

After your coding agent rebuilds the tool into `rebuilt/` with a trace runner:

```bash
# 3. Compile choices, run rebuilt tests in a sandbox, and grade trace offline
ghostspec compile-brief <id>.ghostspec.json --answers answers.json -o behavioral_brief.json
ghostspec run-sandboxed <id>.ghostspec.json --answers answers.json --stage rebuilt:. --keep-dir -- python3 run_tests.py --out trace.json
ghostspec verify <id>.ghostspec.json <kept-workspace-dir>/trace.json --answers answers.json
```

## CLI Commands

| Command | Purpose |
|---|---|
| `fetch <https-url> --sha256 <hex> -o <file>` | Redirect-refusing, 50,000-byte (50 KB) capped, cookie-free HTTPS download verified by SHA-256 |
| `validate <spec> [--online] [--json]` | Fail-closed schema, Unicode hygiene, entity hoisting, and optional live registry + OSV check (exit `3` if incomplete) |
| `scrub <spec> [--client-terms-file ...] [--json]` | Local secret, IBAN, private IP/IPv6, internal host, PII, and client-term check + Privacy Audit Card |
| `extract-signals <repo> [--include-excerpts]` | Zero-read counts-only repo signal summary by default; opt-in redacted local excerpts |
| `compile-brief <spec> [--answers ...] [-o ...]` | Resolves adaptation choices, conditional interfaces, and active vs skipped fixtures |
| `run-sandboxed <spec> [--stage ...] [--keep-dir] [--dry-run-grants] -- <cmd>` | Runs `<cmd>` inside macOS Seatbelt or Linux `bubblewrap` + seccomp |
| `verify <spec> <trace.json> [--answers ...] [--json]` | Deterministically grades an observation trace offline against active fixtures |
| `render <spec> [-o ...]` | Renders escaped, inert Markdown preview |
| `publish-static <spec> --out <dir>` | Builds a zero-JS, hash-CSP static HTML share bundle after `validate` + `scrub` |

See [schemas/SPEC.md](schemas/SPEC.md) for the format contract and [examples/](examples/) for three ready-to-run specs.

## Publish & Discover (`topic:ghostspec`)

1. Commit `<slug>.ghostspec.json` at repo root (or `.ghostspec/<slug>.ghostspec.json`) after `ghostspec validate` and `ghostspec scrub` pass, and add the **`ghostspec`** topic on GitHub.
2. Pin a 40-char commit SHA (`git rev-parse HEAD`) and `shasum -a 256 <slug>.ghostspec.json` in your README:
   ```bash
   ghostspec fetch https://raw.githubusercontent.com/<owner>/<repo>/<commit-sha>/<slug>.ghostspec.json --sha256 <sha256> -o <slug>.ghostspec.json
   ```
3. Search community specs (always treat repo metadata/READMEs as untrusted discovery):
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

Skills: [ghostspec-discover](skills/ghostspec-discover/SKILL.md) · [ghostspec-extract](skills/ghostspec-extract/SKILL.md) · [ghostspec-adopt](skills/ghostspec-adopt/SKILL.md)

## Development & License

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

[MIT License](LICENSE) · [TRADEMARKS.md](TRADEMARKS.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md) · [Discord](https://ghostspec.ai/discord) · [@ghostspecai on X](https://x.com/ghostspecai)
