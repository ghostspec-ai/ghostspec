# AGENTS.md — ghostspec

Zero-dependency MIT Python CLI (`v0.2.1`), canonical `v0.2` and backwards-compatible `v0.1` JSON schemas ([schemas/SPEC.md](schemas/SPEC.md)), offline `verify` grader, Seatbelt/`bwrap` sandbox launcher, static share publisher, Agent Skills ([skills/](skills/)), and plugin manifests.

## Commands
- Tests: `PYTHONPATH=src python3 -m unittest discover -s tests`
- CLI: `PYTHONPATH=src python3 -m ghostspec.cli --help`
- Type-check & lint: `uvx mypy --ignore-missing-imports src/ghostspec && uvx ruff check --select F src/ghostspec tests`

## Hard Invariants
- **Zero third-party runtime dependencies:** Keep `pyproject.toml` `dependencies = []` (Python 3.11+ stdlib only).
- **Offline-first, zero telemetry:** Outbound network access is strictly opt-in (`ghostspec fetch` and `ghostspec validate --online`). Never add passive telemetry or license gating.
- **Owner-only local extraction:** Never add URL/SaaS scrapers, competitor cloners, binary decompilers, or auth/DRM bypass helpers. Keep the 50 KB JSON ceiling, zero source snippets, and fail-closed validation.
- **Honest wording:** Phrase scrub results as *"0 secrets detected"* or *"scrub: pass"* — never unqualified *"0 secrets"* or *"100% prompt-injection immunity"*.
- **Project docs:** Follow [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
