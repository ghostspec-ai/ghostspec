## Summary
- What changed and why.

## Checklist
- [ ] Zero third-party runtime dependencies (`pyproject.toml` `dependencies = []`)
- [ ] `PYTHONPATH=src python3 -m unittest discover -s tests` passes
- [ ] `uvx mypy --ignore-missing-imports src/ghostspec` passes
- [ ] `uvx ruff check --select F src/ghostspec tests` passes
- [ ] Docs/tests updated if behavior or schema changed
