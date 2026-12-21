"""Independent trace adapter that executes `csv_totals.summarize` on redacted brief inputs and emits `trace.json`."""

from __future__ import annotations

import argparse
from decimal import Decimal
import json
from pathlib import Path
from typing import Any

from csv_totals import summarize


def _to_json_number(val: Any) -> Any:
    if isinstance(val, Decimal):
        return float(val) if val % 1 != 0 else int(val)
    if isinstance(val, dict):
        return {k: _to_json_number(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_to_json_number(x) for x in val]
    return val


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--brief", default="behavioral_brief.json")
    ap.add_argument("--out", default="trace.json")
    ap.add_argument("--spec-sha256", default="")
    ap.add_argument("--break-avg", action="store_true", help="Deliberately corrupt averages to verify FAIL grading")
    args = ap.parse_args()

    brief = json.loads(Path(args.brief).read_text(encoding="utf-8"), parse_float=Decimal)
    rounding = brief["resolved_adaptation_choices"].get("rounding_mode", "half_up")
    cases: dict[str, Any] = {}
    for fix in brief["acceptance_fixtures"]:
        fid = fix["id"]
        if "steps" in fix:
            recorded = []
            for st in fix["steps"]:
                resp = summarize(st["input"]["amounts"], rounding_mode=rounding, break_avg=args.break_avg)
                recorded.append({"op": st["op"], "input": _to_json_number(st["input"]), "response": _to_json_number(resp)})
            cases[fid] = {"steps": recorded}
        else:
            resp = summarize(fix["given_input"]["amounts"], rounding_mode=rounding, break_avg=args.break_avg)
            cases[fid] = {"actual_output": _to_json_number(resp)}

    trace: dict[str, Any] = {
        "trace_version": "0.2",
        "spec_id": brief["spec_id"],
        "adapter": "quickstart-walkthrough/1.0",
        "resolved_adaptation_choices": brief["resolved_adaptation_choices"],
        "cases": cases,
    }
    spec_sha = args.spec_sha256 or str(brief.get("spec_sha256") or "")
    if spec_sha:
        trace["spec_sha256"] = spec_sha
    Path(args.out).write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
