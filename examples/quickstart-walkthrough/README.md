# Quickstart Walkthrough (100% Offline, End-to-End)

Run the complete `validate` -> `compile-brief` -> `run-sandboxed` -> `verify` loop locally with zero network access:

```bash
SPEC=examples/quickstart-walkthrough/csv-totals.ghostspec.json

# 1. Validate and copy the printed 64-char SHA-256
ghostspec validate "$SPEC"

# 2. Preview sandbox grants (binds spec, choices, command, timeout, and staged file SHA-256s)
ghostspec run-sandboxed "$SPEC" --stage examples/quickstart-walkthrough/rebuilt:. --dry-run-grants -- python3 run_tests.py --out trace.json

# 3. Execute inside macOS Seatbelt or Linux bubblewrap (workspace behavioral_brief.json has answer keys redacted)
ghostspec run-sandboxed "$SPEC" --stage examples/quickstart-walkthrough/rebuilt:. --keep-dir -- python3 run_tests.py --out trace.json

# 4. Grade the emitted trace offline (use the Kept workspace dir printed on stderr)
ghostspec verify "$SPEC" <kept-workspace-dir>/trace.json

# 5. Confirm a broken rebuild fails verification
ghostspec run-sandboxed "$SPEC" --stage examples/quickstart-walkthrough/rebuilt:. --keep-dir -- python3 run_tests.py --break-avg --out trace.json
ghostspec verify "$SPEC" <kept-workspace-dir>/trace.json
```
