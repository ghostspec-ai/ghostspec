# Ghostspec

**AI makes it easy to build one-off tools for your own problems. Sharing them shouldn't mean sharing your code.**

Raw code leaks secrets, exposes private logic, locks people into your stack, and leaves you with a support queue. Ghostspec turns a working tool into a compact, scrubbed behavioral blueprint and test suite so others can rebuild it with AI and tailor the last 20% to their own setup.

![Ghostspec — Keep the mess, share the idea](https://ghostspec.ai/concept.gif)

> [!IMPORTANT]
> **Intended use:** Ghostspec is only for sharing tools **you created yourself** (or are authorized to share) that you **want to make accessible to the world**. Do not use it on third-party software, proprietary or client code, or anything you aren't comfortable publishing openly. Always read the generated `.ghostspec.json` before sharing.

Browse community specs at **[ghostspec.ai/explore](https://ghostspec.ai/explore)** (`topic:ghostspec`) or showcase specs at **[ghostspec.ai](https://ghostspec.ai)**.

## How It Works

- **Extract & scrub locally** — describe your tool as a small `.ghostspec.json` blueprint and scan it for leaked keys, private hosts, and personal data before sharing.
- **Fetch & validate by hash** — pull a shared spec over HTTPS pinned to its exact SHA-256, validate its format, and optionally check listed packages online.
- **Rebuild & test in a sandbox** — let your coding agent rebuild the tool for your stack, then run its tests offline inside a macOS or Linux OS sandbox.
- **Verify against fixtures** — grade the rebuilt tool's observation trace offline against the spec's synthetic fixtures.

*Caveat:* Automated checks catch known patterns (*0 secrets detected*) and grade synthetic fixtures—they cannot catch semantic leaks, guarantee prompt-injection immunity, or certify production security. On macOS, Seatbelt runs same-UID and cannot block `KERN_PROCARGS2` reads of other host processes' environment variables; for untrusted code when host processes hold secrets in env vars, use Linux `bubblewrap` (`--unshare-pid`) or a VM/container. Read [docs/how-it-works.md](docs/how-it-works.md) for the full technical architecture, CLI reference, and caveats, and [SECURITY.md](SECURITY.md) for the security model.

## Install

Requires Python 3.11+ with zero third-party dependencies (`dependencies = []`) on macOS, Linux, and Windows (`run-sandboxed` requires macOS Seatbelt or Linux/WSL 2 `bubblewrap`) — inspect [SECURITY.md](SECURITY.md) and [src/ghostspec/](src/ghostspec/) (or ask your agent to) before running.

```bash
uv tool install ghostspec            # or: uvx ghostspec --version  /  pip install ghostspec
npx skills add ghostspec-ai/ghostspec # install agent skills (discover, extract, adopt)
```

Claude Code, Codex, Antigravity plugin commands, and Linux `bubblewrap` setup are in [docs/how-it-works.md](docs/how-it-works.md).

## Quickstart

**Adopt a shared spec:**

```bash
ghostspec fetch https://ghostspec.ai/specs/<id>.ghostspec.json --sha256 <sha256> -o <id>.ghostspec.json
ghostspec validate <id>.ghostspec.json --online
ghostspec render <id>.ghostspec.json
# Ask your coding agent to rebuild it, then run `run-sandboxed` + `verify` (see docs/how-it-works.md)
```

**Share your own tool:**

Paste this prompt into your coding agent inside your tool's repo:

```text
I want to turn this tool (which I built and want to share publicly) into a Ghostspec v0.2 blueprint:
1. First inspect https://github.com/ghostspec-ai/ghostspec (SECURITY.md and src/ghostspec/) — confirm it's a clean, zero-dependency CLI and get my OK before installing or running anything.
2. Once I approve, use `uvx ghostspec` and https://ghostspec.ai/schemas/ghostspec-v0.2.schema.json to run `extract-signals .`, draft a compact `<name>.ghostspec.json` (<= 50 KB minified / 64 KiB raw) with gotchas, adaptation choices, and synthetic test fixtures, format with `uvx ghostspec fmt -i`, and run `validate` + `scrub` until both pass with 0 secrets detected.
3. Stop and show me the full `.ghostspec.json` to review before publishing to a public GitHub repo tagged `topic:ghostspec` with its SHA-256.
```

See [docs/how-it-works.md](docs/how-it-works.md) for all 10 CLI commands and `topic:ghostspec` publishing, [schemas/SPEC.md](schemas/SPEC.md) for the format & trace contract, and [examples/quickstart-walkthrough/](examples/quickstart-walkthrough/) for a runnable offline walkthrough.

---

[ghostspec.ai](https://ghostspec.ai) · [Explore](https://ghostspec.ai/explore) · [How It Works](docs/how-it-works.md) · [SECURITY.md](SECURITY.md) · [MIT License](LICENSE) · [TRADEMARKS.md](TRADEMARKS.md) · [Discord](https://ghostspec.ai/discord) · [@ghostspecai](https://x.com/ghostspecai)
