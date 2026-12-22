"""Minimal zero-dependency reference rebuild of `csv-totals.ghostspec.json`."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_DOWN, ROUND_HALF_UP
from typing import Any


def summarize(amounts: list[int | float | Decimal], *, rounding_mode: str = "half_up", break_avg: bool = False) -> dict[str, Any]:
    if not isinstance(amounts, list):
        raise ValueError("amounts must be a list of finite numeric values.")
    if not amounts:
        return {"status": "error", "count": 0, "total": Decimal("0"), "average": Decimal("0")}
    dec_vals: list[Decimal] = []
    for v in amounts:
        if isinstance(v, bool) or v is None:
            raise ValueError("Malformed expense row: boolean or null amount is not allowed.")
        try:
            d = v if isinstance(v, Decimal) else Decimal(str(v))
        except (InvalidOperation, ValueError, TypeError) as exc:
            raise ValueError("Malformed expense row: amount is not a valid decimal number.") from exc
        if not d.is_finite():
            raise ValueError("Malformed expense row: non-finite amount is not allowed.")
        dec_vals.append(d)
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
        "total": total,
        "average": avg,
    }
