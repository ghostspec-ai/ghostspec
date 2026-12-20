# Contributing to Ghostspec

Contributions are welcome under the [MIT License](LICENSE). By submitting a pull request, you agree that your contribution is licensed under MIT.

## Core Invariants

- Keep `pyproject.toml` `dependencies = []` (Python 3.11+ standard library only).
- Keep the CLI offline-first (`fetch` and `validate --online` are the only opt-in network commands).
- Keep extraction strictly local to repositories you own or are authorized to share.

## Local Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
uvx mypy --ignore-missing-imports src/ghostspec
uvx ruff check --select F src/ghostspec tests
```

## Security Issues

Report vulnerabilities privately via [SECURITY.md](SECURITY.md) — never in a public issue.
