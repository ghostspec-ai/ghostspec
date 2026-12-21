"""Minimal zero-dependency reference rebuild of `csv-totals.ghostspec.json`."""

from __future__ import annotations

from decimal import Decimal, ROUND_DOWN, ROUND_HALF_UP
from typing import Any


def summarize(amounts: list[int | float | Decimal], *, rounding_mode: str = "half_up", break_avg: bool = False) -> dict[str, Any]:
    if not amounts:
        return {"status": "error", "count": 0, "total": Decimal("0"), "average": Decimal("0")}
    dec_vals = [v if isinstance(v, Decimal) else Decimal(str(v)) for v in amounts]
    if any(v < 0 for v in dec_vals):
        return {"status": "error", "count": 0, "total": Decimal("0"), "average": Decimal("0")}
    total = sum(dec_vals, Decimal("0"))
    mode = ROUND_DOWN if rounding_mode == "truncate" else ROUND_HALF_UP
    avg = (total / Decimal(len(dec_vals))).quantize(Decimal("0.01"), rounding=mode)
    if break_avg:
        avg += Decimal("1.00")
    return {
        "status": "ok",
        "count": len(dec_vals),
        "total": total.normalize(),
        "average": avg.normalize(),
    }
