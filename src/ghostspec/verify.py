"""Deterministic offline trace grader (`ghostspec verify`) for v0.1 and v0.2 fixtures."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
import hashlib
import math
import re
from typing import Any

from .sandbox import compile_behavioral_brief
from .validator import (
    MAX_DATA_NODES_PER_SEQUENCE,
    MAX_JSON_DEPTH,
    MAX_SAFE_INT,
    MAX_SEQUENCE_DATA_ITEMS,
    MAX_UNORDERED_JSON_ITEMS,
    is_strict_bool,
    is_strict_int,
    load_json_strict,
    read_bounded,
    validate_file_full,
)

MAX_TRACE_BYTES = 2_097_152
MAX_TRACE_NODES = 50_000
MAX_TRACE_STRING_LEN = 65_536
MAX_UNORDERED_LIST_LEN = MAX_UNORDERED_JSON_ITEMS
MAX_ERRORS_PER_CASE = 32
CAPTURE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$", re.ASCII)
ADAPTER_LABEL_RE = re.compile(r"^[A-Za-z0-9._:/ -]{1,80}$", re.ASCII)
OBSERVED_CALL_KEY_RE = re.compile(r"^(?:domain:[A-Za-z0-9._:/-]{1,253}|(?:service|cli):[A-Za-z0-9._:/-]{1,120})$", re.ASCII)


def _has_lone_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def _check_trace_budget_and_surrogates(obj: Any) -> None:
    """Enforce trace-wide depth, aggregate node budget, and absence of lone surrogates."""
    nodes = 0
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError(f"Trace nesting depth exceeds maximum ({MAX_JSON_DEPTH}).")
        nodes += 1
        if nodes > MAX_TRACE_NODES:
            raise ValueError(f"Trace aggregate node count exceeds maximum ({MAX_TRACE_NODES}).")
        if isinstance(cur, str):
            if _has_lone_surrogate(cur):
                raise ValueError("Trace contains forbidden lone UTF-16 surrogate code point.")
            if len(cur) > MAX_TRACE_STRING_LEN:
                raise ValueError(f"Trace string exceeds maximum length ({MAX_TRACE_STRING_LEN}).")
        elif isinstance(cur, Decimal):
            if not cur.is_finite():
                raise ValueError("Trace contains non-finite decimal.")
        elif isinstance(cur, float) and not math.isfinite(cur):
            raise ValueError("Trace contains non-finite float.")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str) or _has_lone_surrogate(k):
                    raise ValueError("Trace contains invalid or surrogate object key.")
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                stack.append((item, depth + 1))


def _count_and_validate_seq_value(
    obj: Any,
    label: str,
    max_nodes: int,
    errors: list[str],
    *,
    strict_input: bool = False,
    allow_float_input: bool = False,
) -> int:
    """Validate bounded structure on sequence step input/response without echoing raw trace keys."""
    nodes = 0
    stack: list[tuple[Any, int]] = [(obj, 0)]
    max_d = 8 if strict_input else MAX_JSON_DEPTH
    max_s = 240 if strict_input else MAX_TRACE_STRING_LEN
    while stack:
        cur, depth = stack.pop()
        if depth > max_d:
            errors.append(f"{label}: nesting depth exceeds maximum ({max_d}).")
            return nodes
        nodes += 1
        if nodes > max_nodes:
            errors.append(f"{label}: node count exceeds sequence budget ({max_nodes}).")
            return nodes
        if cur is None or is_strict_bool(cur):
            continue
        if is_strict_int(cur):
            if strict_input and not (-MAX_SAFE_INT <= cur <= MAX_SAFE_INT):
                errors.append(f"{label}: integer out of safe Data range.")
                return nodes
            continue
        if isinstance(cur, Decimal):
            if not cur.is_finite():
                errors.append(f"{label}: invalid float value.")
                return nodes
            if strict_input and (not allow_float_input or not (-MAX_SAFE_INT <= cur <= MAX_SAFE_INT)):
                errors.append(f"{label}: invalid float value.")
                return nodes
            continue
        if isinstance(cur, float):
            if not math.isfinite(cur):
                errors.append(f"{label}: invalid float value.")
                return nodes
            if strict_input and (not allow_float_input or not (-MAX_SAFE_INT <= cur <= MAX_SAFE_INT)):
                errors.append(f"{label}: invalid float value.")
                return nodes
            continue
        if isinstance(cur, str):
            if len(cur) > max_s:
                errors.append(f"{label}: string exceeds maximum length ({max_s}).")
                return nodes
            continue
        if isinstance(cur, list):
            max_items = MAX_SEQUENCE_DATA_ITEMS if strict_input else 128
            if len(cur) > max_items:
                errors.append(f"{label}: array exceeds {max_items} elements.")
                return nodes
            for item in cur:
                stack.append((item, depth + 1))
            continue
        if isinstance(cur, dict):
            max_keys = 64 if strict_input else 128
            if len(cur) > max_keys:
                errors.append(f"{label}: object exceeds {max_keys} keys.")
                return nodes
            for v in cur.values():
                stack.append((v, depth + 1))
            continue
        errors.append(f"{label}: unsupported JSON value type.")
        return nodes
    return nodes


def _validate_observed_calls(obs_calls: Any, errors: list[str]) -> dict[str, int] | None:
    if obs_calls is None:
        return None
    if not isinstance(obs_calls, dict):
        errors.append("observed_calls must be a JSON object when provided.")
        return None
    clean: dict[str, int] = {}
    for idx, (k, v) in enumerate(obs_calls.items()):
        if not isinstance(k, str) or OBSERVED_CALL_KEY_RE.fullmatch(k) is None:
            errors.append(f"observed_calls entry #{idx} has invalid target key format.")
            return None
        if not is_strict_int(v) or v < 0:
            errors.append(f"observed_calls entry #{idx} must be a non-negative integer.")
            return None
        clean[k] = v
    return clean


def _to_exact_decimal(val: int | float | Decimal) -> Decimal | None:
    if is_strict_bool(val):
        return None
    if isinstance(val, Decimal):
        return val if val.is_finite() else None
    if isinstance(val, int):
        return Decimal(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            return None
        try:
            d = Decimal(str(val))
        except (InvalidOperation, ValueError):
            return None
        return d if d.is_finite() else None
    return None


def _canonical_decimal_key(d: Decimal) -> tuple[int, tuple[int, ...], int]:
    """Context-free canonical key for exact Decimal multiset comparison (never rounds to 28 digits)."""
    sign, digits, exp = d.as_tuple()
    if not isinstance(exp, int):
        raise ValueError("Unsupported non-finite numeric value in unordered comparison.")
    i = 0
    n = len(digits)
    while i < n and digits[i] == 0:
        i += 1
    if i == n:
        return (0, (), 0)
    j = n
    while j > i and digits[j - 1] == 0:
        j -= 1
        exp += 1
    return (sign, digits[i:j], exp)


def _strict_equal(a: Any, b: Any, *, numeric_equiv: bool = False) -> bool:
    """Strict JSON equality with zero bool/int coercion; exact Decimal comparison (v0.2 allows int==Decimal)."""
    if is_strict_bool(a) or is_strict_bool(b):
        return is_strict_bool(a) and is_strict_bool(b) and a == b
    if a is None or b is None:
        return a is None and b is None
    if numeric_equiv and isinstance(a, (int, float, Decimal)) and isinstance(b, (int, float, Decimal)):
        da = _to_exact_decimal(a)
        db = _to_exact_decimal(b)
        return da is not None and db is not None and da == db
    if isinstance(a, (float, Decimal)) and isinstance(b, (float, Decimal)):
        da = _to_exact_decimal(a)
        db = _to_exact_decimal(b)
        return da is not None and db is not None and da == db
    if type(a) is not type(b):
        return False
    if isinstance(a, (int, str)):
        return a == b
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_equal(x, y, numeric_equiv=numeric_equiv) for x, y in zip(a, b))
    if isinstance(a, dict):
        return set(a.keys()) == set(b.keys()) and all(_strict_equal(a[k], b[k], numeric_equiv=numeric_equiv) for k in a)
    return False


def _subset_match(expected: Any, actual: Any, *, numeric_equiv: bool = False) -> bool:
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return False
        for k, ev in expected.items():
            if k not in actual or not _subset_match(ev, actual[k], numeric_equiv=numeric_equiv):
                return False
        return True
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(expected) != len(actual):
            return False
        return all(_subset_match(ev, av, numeric_equiv=numeric_equiv) for ev, av in zip(expected, actual))
    return _strict_equal(expected, actual, numeric_equiv=numeric_equiv)


def _canonical_unordered_key(val: Any, *, numeric_equiv: bool = False) -> Any:
    """Build a strictly typed, hashable canonical key for O(N log N) unordered JSON multiset comparison."""
    if is_strict_bool(val):
        return ("B", val)
    if val is None:
        return ("N", None)
    if numeric_equiv and isinstance(val, (int, float, Decimal)):
        dn = _to_exact_decimal(val)
        if dn is None:
            raise ValueError("Unsupported non-finite numeric value in unordered comparison.")
        return ("NUM", _canonical_decimal_key(dn))
    if is_strict_int(val):
        return ("I", val)
    if isinstance(val, (float, Decimal)):
        dn = _to_exact_decimal(val)
        if dn is None:
            raise ValueError("Unsupported non-finite numeric value in unordered comparison.")
        return ("F", _canonical_decimal_key(dn))
    if isinstance(val, str):
        return ("S", val)
    if isinstance(val, dict):
        return ("D", tuple(sorted((k, _canonical_unordered_key(v, numeric_equiv=numeric_equiv)) for k, v in val.items())))
    if isinstance(val, list):
        if len(val) > MAX_UNORDERED_LIST_LEN:
            raise ValueError(f"unordered_json list exceeds maximum size ({MAX_UNORDERED_LIST_LEN}).")
        return ("L", tuple(sorted((_canonical_unordered_key(x, numeric_equiv=numeric_equiv) for x in val), key=repr)))
    raise ValueError("Unsupported JSON value type in unordered comparison.")


def _unordered_match(expected: Any, actual: Any, *, numeric_equiv: bool = False) -> bool:
    if isinstance(expected, dict):
        if not isinstance(actual, dict) or set(expected.keys()) != set(actual.keys()):
            return False
        return all(_unordered_match(expected[k], actual[k], numeric_equiv=numeric_equiv) for k in expected)
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(expected) != len(actual):
            return False
        if len(expected) > MAX_UNORDERED_LIST_LEN:
            raise ValueError(f"unordered_json list exceeds maximum size ({MAX_UNORDERED_LIST_LEN}).")
        return _canonical_unordered_key(expected, numeric_equiv=numeric_equiv) == _canonical_unordered_key(actual, numeric_equiv=numeric_equiv)
    return _strict_equal(expected, actual, numeric_equiv=numeric_equiv)


def _resolve_selector(root: Any, selector: list[str | int]) -> tuple[bool, Any]:
    cur = root
    for seg in selector:
        if isinstance(seg, str):
            if not isinstance(cur, dict) or seg not in cur:
                return False, None
            cur = cur[seg]
        elif is_strict_int(seg):
            if not isinstance(cur, list) or not (0 <= seg < len(cur)):
                return False, None
            cur = cur[seg]
        else:
            return False, None
    return True, cur


def _format_target_key(target: dict[str, str]) -> str:
    if "domain" in target:
        return f"domain:{target['domain'].lower()}"
    if "service" in target:
        return f"service:{target['service']}"
    return f"cli:{target['cli']}"


def _is_valid_capture_value(val: Any, *, allow_float: bool = False) -> bool:
    if is_strict_int(val):
        return -MAX_SAFE_INT <= val <= MAX_SAFE_INT
    if allow_float and isinstance(val, Decimal):
        return val.is_finite() and (-MAX_SAFE_INT <= val <= MAX_SAFE_INT)
    if allow_float and isinstance(val, float):
        return math.isfinite(val) and (-MAX_SAFE_INT <= val <= MAX_SAFE_INT)
    if isinstance(val, str):
        return CAPTURE_ID_RE.fullmatch(val) is not None
    return False


def _verify_mock_calls(fix: dict[str, Any], obs: dict[str, Any], errors: list[str]) -> tuple[dict[str, int] | None, int]:
    """Verify declared mock reply consumption and reject non-zero calls to unmocked targets."""
    if "observed_calls" in obs and obs["observed_calls"] is None:
        errors.append("observed_calls must be a JSON object when provided.")
        obs_calls: dict[str, int] | None = None
    else:
        obs_calls = _validate_observed_calls(obs.get("observed_calls"), errors)
    mocked_targets: set[str] = set()
    matched = 0
    for mock_obj in fix.get("mocks") or []:
        tkey = _format_target_key(mock_obj["target"])
        mocked_targets.add(tkey)
        expected_n = len(mock_obj["replies"])
        if obs_calls is None or tkey not in obs_calls:
            errors.append(f"mock target {tkey!r}: missing observed_calls counter (expected {expected_n} consumed reply/replies).")
        elif obs_calls[tkey] != expected_n:
            errors.append(f"mock target {tkey!r}: observed call count did not match scripted reply count ({expected_n}).")
        else:
            matched += 1
    if obs_calls is not None:
        for tkey, cnt in obs_calls.items():
            if cnt > 0 and tkey not in mocked_targets:
                errors.append("observed_calls reported unexpected non-zero call count for unmocked target.")
    return obs_calls, matched


def _grade_single_call(fix: dict[str, Any], obs: Any, *, numeric_equiv: bool = False) -> dict[str, Any]:
    fid = fix["id"]
    evidence = fix.get("evidence", "unspecified")
    errors: list[str] = []
    if not isinstance(obs, dict) or "actual_output" not in obs:
        return {
            "id": fid, "kind": "single_call", "evidence": evidence, "status": "FAIL",
            "checks_passed": 0, "negatives_checked": 0,
            "prose_negatives_manual": len(fix["must_not_happen"]),
            "errors": ["Missing 'actual_output' in trace case."],
        }
    actual = obs["actual_output"]
    expected = fix["expected_output"]
    comp = fix["comparison"]

    matched = False
    if comp == "exact_bytes":
        if isinstance(expected, str) and isinstance(actual, str):
            matched = expected.encode("utf-8") == actual.encode("utf-8")
        else:
            errors.append("exact_bytes requires UTF-8 string expected_output and actual_output.")
    elif comp == "exact_json":
        matched = _strict_equal(expected, actual, numeric_equiv=numeric_equiv)
    elif comp == "subset_json":
        matched = _subset_match(expected, actual, numeric_equiv=numeric_equiv)
    elif comp == "unordered_json":
        try:
            matched = _unordered_match(expected, actual, numeric_equiv=numeric_equiv)
        except ValueError as exc:
            errors.append(str(exc))

    if not matched and not errors:
        errors.append(f"actual_output did not satisfy comparison={comp!r}.")

    _verify_mock_calls(fix, obs, errors)

    return {
        "id": fid,
        "kind": "single_call",
        "evidence": evidence,
        "status": "PASS" if not errors else "FAIL",
        "checks_passed": 1 if not errors else 0,
        "negatives_checked": 0,
        "prose_negatives_manual": len(fix["must_not_happen"]),
        "errors": errors,
    }


def _grade_sequence_step(
    snum: int,
    exp_st: dict[str, Any],
    rec_st: Any,
    captures: dict[str, Any],
    seq_nodes: int,
    errors: list[str],
    *,
    is_v02: bool = False,
) -> tuple[int, int, bool]:
    if not isinstance(rec_st, dict) or not {"op", "input", "response"}.issubset(rec_st.keys()):
        errors.append(f"step[{snum}]: recorded step must include keys 'op', 'input', 'response'.")
        return seq_nodes, 0, False
    if rec_st["op"] != exp_st["op"]:
        errors.append(f"step[{snum}]: op did not match expected operation {exp_st['op']!r}.")

    seq_nodes += _count_and_validate_seq_value(
        rec_st["input"],
        f"step[{snum}].input",
        max(1, MAX_DATA_NODES_PER_SEQUENCE - seq_nodes),
        errors,
        strict_input=True,
        allow_float_input=is_v02,
    )
    seq_nodes += _count_and_validate_seq_value(
        rec_st["response"], f"step[{snum}].response", max(1, MAX_DATA_NODES_PER_SEQUENCE - seq_nodes), errors, strict_input=False
    )
    if seq_nodes > MAX_DATA_NODES_PER_SEQUENCE:
        errors.append(f"Sequence aggregate trace node count ({seq_nodes}) exceeds limit {MAX_DATA_NODES_PER_SEQUENCE}.")
        return seq_nodes, 0, True

    checks = 0
    expected_input = exp_st["input"]
    if "inject" in exp_st:
        if not isinstance(expected_input, dict):
            errors.append(f"step[{snum}]: inject requires object input.")
        else:
            expected_input = dict(expected_input)
            missing_cap = False
            for inj in exp_st["inject"]:
                src_name = inj["from"]
                if src_name not in captures:
                    errors.append(f"step[{snum}]: required prior capture {src_name!r} unavailable for inject.")
                    missing_cap = True
                else:
                    expected_input[inj["key"]] = captures[src_name]
            if not missing_cap:
                if not _strict_equal(expected_input, rec_st["input"], numeric_equiv=is_v02):
                    errors.append(f"step[{snum}]: recorded step input did not match spec input + injected captures.")
                else:
                    checks += 1
    elif not _strict_equal(expected_input, rec_st["input"], numeric_equiv=is_v02):
        errors.append(f"step[{snum}]: recorded step input did not match spec input.")
    else:
        checks += 1

    resp = rec_st["response"]
    for ei, exp_chk in enumerate(exp_st["expect"]):
        ok_path, actual_val = _resolve_selector(resp, exp_chk["at"])
        if not ok_path:
            errors.append(f"step[{snum}].expect[{ei}]: selector {exp_chk['at']!r} not found in response.")
        elif not _strict_equal(actual_val, exp_chk["equals"], numeric_equiv=is_v02):
            errors.append(f"step[{snum}].expect[{ei}]: value at {exp_chk['at']!r} did not strictly match expected value.")
        else:
            checks += 1

    for bnd in exp_st.get("bind") or []:
        ok_path, cap_val = _resolve_selector(resp, bnd["at"])
        if not ok_path:
            errors.append(f"step[{snum}].bind[{bnd['as']!r}]: selector {bnd['at']!r} not found in response.")
        elif not _is_valid_capture_value(cap_val, allow_float=is_v02):
            errors.append(f"step[{snum}].bind[{bnd['as']!r}]: captured value must be a safe number or ASCII identifier (1..64 chars).")
        else:
            captures[bnd["as"]] = cap_val
    return seq_nodes, checks, False


def _grade_sequence_negatives(
    negatives: list[dict[str, Any]],
    rec_steps: list[Any],
    obs_calls: dict[str, int] | None,
    errors: list[str],
    *,
    is_v02: bool = False,
) -> int:
    checked = 0
    for ni, neg in enumerate(negatives):
        if len(errors) >= MAX_ERRORS_PER_CASE:
            break
        if "absent_key" in neg or "forbidden_key" in neg:
            key_field = "forbidden_key" if "forbidden_key" in neg else "absent_key"
            step_rec = rec_steps[neg["step"] - 1]
            resp = step_rec.get("response") if isinstance(step_rec, dict) else None
            ok_p, parent = _resolve_selector(resp, neg["parent"])
            if not ok_p or not isinstance(parent, dict):
                errors.append(f"negative[{ni}]: parent selector {neg['parent']!r} on step {neg['step']} did not resolve to an object.")
            elif neg[key_field] in parent:
                errors.append(f"negative[{ni}]: forbidden key {neg[key_field]!r} was present on step {neg['step']}.")
            else:
                checked += 1
        elif "differs_from" in neg or "forbidden_value" in neg:
            val_field = "forbidden_value" if "forbidden_value" in neg else "differs_from"
            step_rec = rec_steps[neg["step"] - 1]
            resp = step_rec.get("response") if isinstance(step_rec, dict) else None
            ok_p, val = _resolve_selector(resp, neg["at"])
            if not ok_p:
                errors.append(f"negative[{ni}]: selector {neg['at']!r} missing on step {neg['step']} (missing path fails {val_field}).")
            elif _strict_equal(val, neg[val_field], numeric_equiv=is_v02):
                errors.append(f"negative[{ni}]: value at {neg['at']!r} on step {neg['step']} matched forbidden value.")
            else:
                checked += 1
        elif "calls_to" in neg:
            tkey = _format_target_key(neg["calls_to"])
            if obs_calls is None or tkey not in obs_calls:
                errors.append(f"negative[{ni}]: missing observed_calls counter for target {tkey!r} (unavailable observer fails verification).")
            elif obs_calls[tkey] != 0:
                errors.append(f"negative[{ni}]: target {tkey!r} observed call count was non-zero or non-integer (expected 0).")
            else:
                checked += 1
    return checked


def _grade_sequence(fix: dict[str, Any], obs: Any, *, is_v02: bool = False) -> dict[str, Any]:
    fid = fix["id"]
    evidence = fix.get("evidence", "unspecified")
    errors: list[str] = []

    if not isinstance(obs, dict) or not isinstance(obs.get("steps"), list):
        return {
            "id": fid, "kind": "sequence", "evidence": evidence, "status": "FAIL",
            "checks_passed": 0, "negatives_checked": 0,
            "errors": ["Sequence trace case must be an object containing a 'steps' array."],
        }

    exp_steps = fix["steps"]
    rec_steps = obs["steps"]
    if len(rec_steps) != len(exp_steps):
        return {
            "id": fid, "kind": "sequence", "evidence": evidence, "status": "FAIL",
            "checks_passed": 0, "negatives_checked": 0,
            "errors": [f"Step count mismatch: expected {len(exp_steps)}, got {len(rec_steps)}."],
        }

    seq_nodes = 0
    checks_passed = 0
    captures: dict[str, Any] = {}
    for idx, (exp_st, rec_st) in enumerate(zip(exp_steps, rec_steps, strict=True)):
        if len(errors) >= MAX_ERRORS_PER_CASE:
            errors.append(f"Stopped after {MAX_ERRORS_PER_CASE} error(s) in sequence.")
            break
        seq_nodes, step_checks, exceeded_nodes = _grade_sequence_step(
            idx + 1, exp_st, rec_st, captures, seq_nodes, errors, is_v02=is_v02
        )
        checks_passed += step_checks
        if exceeded_nodes:
            break

    obs_calls, mock_checks = _verify_mock_calls(fix, obs, errors)
    checks_passed += mock_checks
    negatives_checked = _grade_sequence_negatives(fix["must_not_happen"], rec_steps, obs_calls, errors, is_v02=is_v02)

    return {
        "id": fid,
        "kind": "sequence",
        "evidence": evidence,
        "status": "PASS" if not errors else "FAIL",
        "checks_passed": checks_passed,
        "negatives_checked": negatives_checked,
        "errors": errors[:MAX_ERRORS_PER_CASE],
    }


def error_receipt(
    msg: str,
    *,
    spec: dict[str, Any] | None = None,
    brief: dict[str, Any] | None = None,
    spec_sha: str | None = None,
    trace_sha: str | None = None,
) -> dict[str, Any]:
    """Build a fail-closed error receipt matching schemas/verify-receipt.v1.schema.json."""
    active_n = len(brief["acceptance_fixtures"]) if brief else 0
    out: dict[str, Any] = {
        "status": "FAIL",
        "error": msg or "Verification failed.",
        "spec_sha256": None if spec_sha == "UNREADABLE" else spec_sha,
        "trace_sha256": None if trace_sha == "UNREADABLE" else trace_sha,
        "active_count": active_n,
        "passed_count": 0,
        "failed_count": active_n,
        "skipped_by_choice": brief["skipped_fixtures"] if brief else [],
        "results": [],
    }
    if spec is not None:
        out["spec_id"] = spec["id"]
        out["schema_version"] = spec["schema_version"]
    return out


_INACTIVE_STEP_OP_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$", re.ASCII)


def _validate_inactive_trace_case(cid: str, obs: dict[str, Any]) -> str | None:
    """Enforce schemas/trace.v1.schema.json structure on inactive conditional cases too."""
    has_actual = "actual_output" in obs
    has_steps = "steps" in obs
    if not has_actual and not has_steps:
        return f"Trace case {cid!r} must contain either 'actual_output' or 'steps'."
    if has_steps:
        steps = obs["steps"]
        if not isinstance(steps, list) or not (1 <= len(steps) <= 12):
            return f"Trace case {cid!r} 'steps' must be an array of 1..12 recorded steps."
        for idx, st in enumerate(steps, start=1):
            if not isinstance(st, dict) or not {"op", "input", "response"}.issubset(st.keys()):
                return f"Trace case {cid!r} step[{idx}] must be an object with 'op', 'input', and 'response'."
            if not isinstance(st["op"], str) or _INACTIVE_STEP_OP_RE.fullmatch(st["op"]) is None:
                return f"Trace case {cid!r} step[{idx}] 'op' must match ^[a-z][a-z0-9_]{{0,31}}$."
    if "observed_calls" in obs:
        oc_errs: list[str] = []
        _validate_observed_calls(obs["observed_calls"], oc_errs)
        if oc_errs:
            return f"Trace case {cid!r}: {oc_errs[0]}"
    return None


def verify_trace_file(
    spec_path: str,
    trace_path: str,
    answers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate spec, compile active fixtures with answers, and deterministically grade an adopter JSON trace."""
    val_res = validate_file_full(spec_path, online=False)
    spec_sha = None if val_res["sha256"] == "UNREADABLE" else val_res["sha256"]
    if val_res["status"] != "PASS" or val_res["_spec"] is None:
        return error_receipt(f"Spec failed validation ({val_res['block_count']} block(s)).", spec_sha=spec_sha)

    spec = val_res["_spec"]
    try:
        brief = compile_behavioral_brief(spec, answers)
    except ValueError as exc:
        return error_receipt(str(exc) or "Invalid adaptation answers.", spec=spec, spec_sha=spec_sha)
    trace_sha: str | None = None

    def fail(msg: str, *, t_sha: str | None = None) -> dict[str, Any]:
        return error_receipt(msg, spec=spec, brief=brief, spec_sha=spec_sha, trace_sha=trace_sha if t_sha is None else t_sha)

    try:
        raw_trace, exceeded = read_bounded(trace_path, max_bytes=MAX_TRACE_BYTES, nofollow=True, label="Trace path")
    except OSError as exc:
        return fail(f"Could not read trace file: {exc}")

    if exceeded:
        return fail(f"Trace file exceeds {MAX_TRACE_BYTES} bytes limit.", t_sha="UNHASHED_OVERSIZED")

    trace_sha = hashlib.sha256(raw_trace).hexdigest()
    try:
        trace = load_json_strict(raw_trace.decode("utf-8"))
        _check_trace_budget_and_surrogates(trace)
    except UnicodeDecodeError:
        return fail("Invalid trace encoding (expected strict UTF-8).")
    except RecursionError:
        return fail(f"Trace nesting depth exceeds maximum ({MAX_JSON_DEPTH}).")
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("Trace "):
            safe_msg = msg
        elif "Duplicate JSON key" in msg:
            safe_msg = "Invalid trace JSON: duplicate object key forbidden."
        elif "Non-standard JSON constant" in msg or "Non-finite JSON number" in msg:
            safe_msg = "Invalid trace JSON: non-finite number or constant forbidden."
        elif "exponent out of supported range" in msg:
            safe_msg = "Invalid trace JSON: number exponent is outside the supported range (-1000..308)."
        else:
            safe_msg = "Invalid trace JSON: syntax or structural violation."
        return fail(safe_msg)

    if not isinstance(trace, dict):
        return fail("Trace top-level value must be a JSON object.")

    allowed_top_keys = frozenset({
        "trace_version",
        "spec_id",
        "spec_sha256",
        "adapter",
        "resolved_adaptation_choices",
        "cases",
    })
    extra_top = sorted(set(trace.keys()) - allowed_top_keys)
    if extra_top:
        return fail(f"Trace contains unsupported top-level key(s): {extra_top}.")

    is_v02 = spec["schema_version"] == "0.2"
    tv = trace.get("trace_version")
    allowed_tv = {"0.1", "0.2"} if is_v02 else {"0.1"}
    if not isinstance(tv, str) or tv not in allowed_tv:
        expected_s = "'0.1' or '0.2'" if is_v02 else "'0.1'"
        return fail(f"Unsupported trace_version (expected {expected_s}, got {type(tv).__name__}).")
    if trace.get("spec_id") != spec["id"]:
        return fail(f"Trace spec_id did not match expected spec {spec['id']!r}.")
    adapter = trace.get("adapter")
    if not isinstance(adapter, str) or ADAPTER_LABEL_RE.fullmatch(adapter) is None:
        return fail("Trace must include safe ASCII 'adapter' label (1..80 chars matching ^[A-Za-z0-9._:/ -]+$).")
    spec_sha256_bound = "spec_sha256" in trace
    if spec_sha256_bound and (not isinstance(trace["spec_sha256"], str) or trace["spec_sha256"] != val_res["sha256"]):
        return fail("Trace spec_sha256 did not match validated spec digest.")
    if "resolved_adaptation_choices" in trace and not _strict_equal(trace["resolved_adaptation_choices"], brief["resolved_adaptation_choices"]):
        return fail("Trace resolved_adaptation_choices did not match compiled adaptation answers.")
    cases = trace.get("cases")
    if not isinstance(cases, dict):
        return fail("Trace must include object 'cases' mapping fixture IDs to observations.")
    all_spec_fixture_ids = {f["id"] for f in spec["acceptance_fixtures"]}
    unknown_case_count = sum(1 for cid in cases if cid not in all_spec_fixture_ids)
    if unknown_case_count:
        return fail(f"Trace contains {unknown_case_count} unrecognized fixture case(s) not declared in spec.")
    active_fixture_ids = {f["id"] for f in brief["acceptance_fixtures"]}
    for cid, obs in cases.items():
        if not isinstance(obs, dict):
            return fail(f"Trace case {cid!r} must be a JSON object.")
        if "actual_output" in obs and "steps" in obs:
            return fail(f"Trace case {cid!r} cannot contain both 'actual_output' and 'steps'.")
        if "observed_calls" in obs and not isinstance(obs["observed_calls"], dict):
            return fail(f"Trace case {cid!r} 'observed_calls' must be a JSON object when provided.")
        if cid not in active_fixture_ids:
            inactive_err = _validate_inactive_trace_case(cid, obs)
            if inactive_err is not None:
                return fail(inactive_err)

    results: list[dict[str, Any]] = []
    for fix in brief["acceptance_fixtures"]:
        fid = fix["id"]
        if fid not in cases:
            missing_rec: dict[str, Any] = {
                "id": fid,
                "kind": "sequence" if "steps" in fix else "single_call",
                "evidence": fix.get("evidence", "unspecified"),
                "status": "FAIL",
                "checks_passed": 0,
                "negatives_checked": 0,
                "errors": [f"Active fixture {fid!r} missing from trace cases."],
            }
            if "steps" not in fix:
                missing_rec["prose_negatives_manual"] = len(fix["must_not_happen"])
            results.append(missing_rec)
            continue
        results.append(
            _grade_sequence(fix, cases[fid], is_v02=is_v02)
            if "steps" in fix
            else _grade_single_call(fix, cases[fid], numeric_equiv=is_v02)
        )

    passed_count = sum(1 for r in results if r["status"] == "PASS")
    failed_count = len(results) - passed_count
    prose_negatives_manual_total = sum(len(f["must_not_happen"]) for f in brief["acceptance_fixtures"] if "steps" not in f)
    warnings: list[str] = []
    if not spec_sha256_bound:
        warnings.append("Trace omitted optional 'spec_sha256' digest binding.")
    return {
        "status": "PASS" if failed_count == 0 and passed_count == len(brief["acceptance_fixtures"]) else "FAIL",
        "spec_id": spec["id"],
        "schema_version": spec["schema_version"],
        "spec_sha256": val_res["sha256"],
        "spec_sha256_bound": spec_sha256_bound,
        "trace_sha256": trace_sha,
        "adapter": adapter,
        "resolved_adaptation_choices": brief["resolved_adaptation_choices"],
        "active_count": len(brief["acceptance_fixtures"]),
        "passed_count": passed_count,
        "failed_count": failed_count,
        "prose_negatives_manual_total": prose_negatives_manual_total,
        "warnings": warnings,
        "skipped_by_choice": brief["skipped_fixtures"],
        "results": results,
    }
