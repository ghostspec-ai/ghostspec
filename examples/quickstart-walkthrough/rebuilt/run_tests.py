"""Independent trace adapter that executes `csv_totals.summarize` on redacted brief inputs and emits exact-Decimal `trace.json`."""

from __future__ import annotations

import argparse
from decimal import Decimal
import json
from pathlib import Path
from typing import Any

from csv_totals import summarize


def _dumps_exact(obj: Any, *, indent: int = 2, _level: int = 0) -> str:
    """Serialize JSON preserving finite Decimal values as exact RFC 8259 numeric tokens (no float conversion)."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, Decimal):
        if not obj.is_finite():
            raise ValueError(f"Non-finite Decimal cannot be serialized: {obj!r}")
        return "0" if obj == 0 else format(obj, "f") if abs(obj.adjusted()) <= 20 else str(obj)
    if isinstance(obj, float):
        return json.dumps(obj, allow_nan=False)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    pad = " " * (indent * _level)
    child_pad = " " * (indent * (_level + 1))
    if isinstance(obj, list):
        if not obj:
            return "[]"
        items = [f"{child_pad}{_dumps_exact(x, indent=indent, _level=_level + 1)}" for x in obj]
        return "[\n" + ",\n".join(items) + f"\n{pad}]"
    if isinstance(obj, dict):
        if not obj:
            return "{}"
        parts = [
            f"{child_pad}{json.dumps(str(k), ensure_ascii=False)}: {_dumps_exact(v, indent=indent, _level=_level + 1)}"
            for k, v in obj.items()
        ]
        return "{\n" + ",\n".join(parts) + f"\n{pad}}}"
    raise TypeError(f"Unsupported JSON value type: {type(obj).__name__}")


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
                recorded.append({"op": st["op"], "input": st["input"], "response": resp})
            cases[fid] = {"steps": recorded}
        else:
            resp = summarize(fix["given_input"]["amounts"], rounding_mode=rounding, break_avg=args.break_avg)
            cases[fid] = {"actual_output": resp}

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
    Path(args.out).write_text(_dumps_exact(trace, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
