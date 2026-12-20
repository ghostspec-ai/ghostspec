# Ghostspec

**AI makes it easy to build one-off tools for your own problems. Sharing them shouldn't mean sharing your code.**

Raw code leaks secrets, exposes private logic, locks people into your stack, and leaves you with a support queue. Ghostspec turns a working tool into a compact, scrubbed behavioral blueprint and test suite so others can rebuild it with AI and tailor the last 20% to their own setup.

> [!IMPORTANT]
> **Intended use:** Ghostspec is only for sharing tools **you created yourself** (or are authorized to share) that you **want to make accessible to the world**. Do not use it on third-party software, proprietary or client code, or anything you aren't comfortable publishing openly. Always read the generated `.ghostspec.json` before sharing.

Browse community specs at **[ghostspec.ai/explore](https://ghostspec.ai/explore)** (`topic:ghostspec`) or showcase specs at **[ghostspec.ai](https://ghostspec.ai)**.

## How It Works

- **Extract & scrub locally** — describe your tool as a small `.ghostspec.json` blueprint and scan it for leaked keys, private hosts, and personal data before sharing.
- **Fetch & validate by hash** — pull a shared spec over HTTPS pinned to its exact SHA-256, validate its format, and optionally check listed packages online.
- **Rebuild & test in a sandbox** — let your coding agent rebuild the tool for your stack, then run its tests offline inside a macOS or Linux OS sandbox.
- **Verify against fixtures** — grade the rebuilt tool's observation trace offline against the spec's synthetic fixtures to confirm it behaves as specified.

*Caveat:* Automated checks catch known patterns (*0 secrets detected*) and grade synthetic fixtures—they cannot catch semantic leaks, guarantee prompt-injection immunity, or certify production security. Read [docs/how-it-works.md](docs/how-it-works.md) for the full technical architecture, CLI reference, and caveats, and [SECURITY.md](SECURITY.md) for the security model.

## Install

Requires Python 3.11+ with zero third-party dependencies (`dependencies = []`).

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

```bash
ghostspec extract-signals /path/to/your-repo   # start a scrubbed <slug>.ghostspec.json
ghostspec validate <slug>.ghostspec.json && ghostspec scrub <slug>.ghostspec.json
# Review the JSON, commit to GitHub with topic `ghostspec`, and share its commit-pinned URL + SHA-256
```

See [docs/how-it-works.md](docs/how-it-works.md) for all 9 CLI commands and `topic:ghostspec` publishing, [schemas/SPEC.md](schemas/SPEC.md) for the format contract, and [examples/](examples/) for three ready-to-run specs.

---

[ghostspec.ai](https://ghostspec.ai) · [Explore](https://ghostspec.ai/explore) · [How It Works](docs/how-it-works.md) · [SECURITY.md](SECURITY.md) · [MIT License](LICENSE) · [TRADEMARKS.md](TRADEMARKS.md) · [Discord](https://ghostspec.ai/discord) · [@ghostspecai](https://x.com/ghostspecai)
