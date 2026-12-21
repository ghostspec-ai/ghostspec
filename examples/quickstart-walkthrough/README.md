# Quickstart Walkthrough (100% Offline, End-to-End)

Run the complete `validate` -> `compile-brief` -> `run-sandboxed` -> `verify` loop locally with zero network access:

```bash
SPEC=examples/quickstart-walkthrough/csv-totals.ghostspec.json

# 1. Validate offline and inspect the printed 64-char SHA-256
ghostspec validate "$SPEC"

# 2. Compile choices into a local behavioral brief (used for rebuilding the app)
ghostspec compile-brief "$SPEC" -o /tmp/csv-totals-brief.json

# 3. Preview sandbox grants and copy the printed Grant Approval SHA
#    (binds spec, choices, resolved command, timeout, and staged file SHA-256s)
ghostspec run-sandboxed "$SPEC" --stage examples/quickstart-walkthrough/rebuilt:. --dry-run-grants -- python3 run_tests.py --out trace.json

# 4. Execute inside macOS Seatbelt or Linux bubblewrap bound to that Grant Approval SHA
#    (workspace behavioral_brief.json has answer keys redacted automatically)
ghostspec run-sandboxed "$SPEC" --stage examples/quickstart-walkthrough/rebuilt:. --require-grant-sha256 <grant-sha> --keep-dir -- python3 run_tests.py --out trace.json

# 5. Grade the emitted trace offline (use the Kept workspace dir printed on stderr)
ghostspec verify "$SPEC" <kept-workspace-dir>/trace.json

# 6. Confirm a broken rebuild fails verification (preview its separate Grant Approval SHA first)
ghostspec run-sandboxed "$SPEC" --stage examples/quickstart-walkthrough/rebuilt:. --dry-run-grants -- python3 run_tests.py --break-avg --out trace.json
ghostspec run-sandboxed "$SPEC" --stage examples/quickstart-walkthrough/rebuilt:. --require-grant-sha256 <break-grant-sha> --keep-dir -- python3 run_tests.py --break-avg --out trace.json
ghostspec verify "$SPEC" <kept-break-workspace-dir>/trace.json
```
