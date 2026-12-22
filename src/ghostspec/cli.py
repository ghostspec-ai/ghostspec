"""Ghostspec v0.2 CLI entrypoint (supports schema_version 0.1 and 0.2)."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import stat
import sys
from pathlib import Path
from typing import Any

from . import __version__
from ._fs import write_atomic_file_nofollow
from .fetch import DEFAULT_FETCH_TIMEOUT_SECS, fetch_spec
from .sandbox import compile_behavioral_brief, run_sandboxed
from .scrubber import extract_signals, scrub_file, scrub_structured_json
from .share import format_spec_json, publish_static_bundle, render_markdown
from .validator import (
    MAX_MINIFIED_SPEC_BYTES,
    MAX_RAW_SPEC_BYTES,
    check_json_budget,
    check_text_hygiene,
    dumps_json_exact,
    load_json_strict,
    read_bounded,
    validate_file_full,
    verify_packages_online,
)
from .verify import error_receipt, verify_trace_file


def _load_answers(raw_arg: str) -> dict[str, Any]:
    """Parse inline JSON objects directly; treat non-JSON strings as bounded regular files. Reject duplicate keys."""
    if not raw_arg:
        return {}
    stripped = raw_arg.strip()
    if stripped.startswith("{"):
        if len(stripped.encode("utf-8")) > 65_536:
            raise ValueError("--answers inline JSON exceeds 64 KiB limit.")
        txt = stripped
    else:
        p = Path(raw_arg)
        if not p.is_file():
            raise ValueError(f"--answers file not found (or invalid inline JSON): {raw_arg!r}")
        raw, exceeded = read_bounded(str(p), max_bytes=65_536)
        if exceeded:
            raise ValueError("--answers file exceeds 64 KiB limit.")
        txt = raw.decode("utf-8")
    try:
        parsed = load_json_strict(txt)
        check_json_budget(parsed, max_depth=8, max_nodes=2_000)
    except RecursionError as exc:
        raise ValueError("answers JSON exceeds maximum nesting depth") from exc
    if not isinstance(parsed, dict):
        raise ValueError("--answers must parse to a JSON object.")
    return parsed


def _load_client_terms(args: argparse.Namespace) -> list[str]:
    terms: list[str] = []
    raw_inline = getattr(args, "client_terms", "") or ""
    if raw_inline:
        terms.extend(t.strip() for t in raw_inline.split(",") if t.strip())
    terms_file = getattr(args, "client_terms_file", "") or ""
    if terms_file:
        raw, exceeded = read_bounded(terms_file, max_bytes=65_536)
        if exceeded:
            raise ValueError("--client-terms-file exceeds 64 KiB limit.")
        for line in raw.decode("utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            for part in line.split(","):
                if part.strip():
                    terms.append(part.strip())
    return terms


def _write_text_no_symlink(out_path: Path, text: str) -> None:
    write_atomic_file_nofollow(out_path, text.encode("utf-8"), mode=0o600, force=True, create_parents=True)


def _load_valid_spec(file_path: str, refusal_prefix: str, *, need_raw: bool = False) -> dict[str, Any] | None:
    res = validate_file_full(file_path, online=False)
    if res["status"] != "PASS" or res["_spec"] is None or (need_raw and res["_raw_bytes"] is None):
        print(f"{refusal_prefix} ({res['block_count']} block(s)).", file=sys.stderr)
        return None
    return res


def _emit_error(exc: Exception, *, as_json: bool = False) -> int:
    if as_json:
        print(json.dumps({"status": "FAIL", "error": str(exc)}, indent=2, allow_nan=False))
    else:
        print(f"Error: {exc}", file=sys.stderr)
    return 1


def cmd_validate(args: argparse.Namespace) -> int:
    res = validate_file_full(args.file, online=args.online)
    res.pop("_spec", None)
    res.pop("_raw_bytes", None)
    is_incomplete = bool(
        res["status"] == "INCOMPLETE"
        or (args.online and res["status"] == "PASS" and res.get("online_incomplete"))
    )
    if is_incomplete:
        res["local_status"] = res.get("local_status", "PASS")
        res["status"] = "INCOMPLETE"
        res["online_incomplete"] = True
    if args.json:
        print(dumps_json_exact(res, indent=2, ensure_ascii=False))
    else:
        display_status = res["status"]
        min_s = (
            f", {res['minified_bytes']}/{MAX_MINIFIED_SPEC_BYTES} minified"
            if res.get("minified_bytes") is not None
            else ""
        )
        print(
            f"[{display_status}] {res['file']} ({res['bytes']} bytes{min_s}, sha256:{res['sha256']}) — "
            f"{res['block_count']} block(s), {res['warn_count']} warning(s)"
        )
        for f in res["findings"]:
            print(f"  - {f['severity']} [{f['code']}] {f['path']}: {f['message']}")
        for pr in res["package_reports"]:
            age_s = f"{pr['age_days']}d" if pr["age_days"] is not None else "n/a"
            print(
                f"  * PKG {pr['ecosystem']}:{pr['name']} -> policy={pr['policy_result']} "
                f"(identity={pr['identity_status']}, advisories={pr['advisory_status']}, age={age_s}, osv={pr['osv_advisories']}, hooks={pr['install_scripts']})"
            )
    if is_incomplete:
        return 3
    if res["status"] != "PASS":
        return 1
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    try:
        info = fetch_spec(args.url, args.sha256, args.output, timeout=args.timeout, force=args.force)
    except (ValueError, OSError) as exc:
        return _emit_error(exc, as_json=args.json)
    info["next_step"] = f"ghostspec validate {shlex.quote(info['destination'])} --online"
    if args.json:
        print(json.dumps(info, indent=2, allow_nan=False))
    else:
        print(f"[FETCHED] {info['url']} -> {info['destination']} ({info['bytes']} bytes, sha256:{info['sha256'][:12]})")
        print(f"Next: {info['next_step']}")
    return 0


_SHARE_INTENT_REMINDER = (
    "[ghostspec] Reminder: Only extract and share tools you created (or are authorized to share) "
    "and intend to make public. Review the generated .ghostspec.json before publishing."
)


def _emit_share_intent_reminder() -> None:
    print(_SHARE_INTENT_REMINDER, file=sys.stderr)


def _write_stdout_utf8(text: str) -> None:
    """Write UTF-8 text to stdout without crashing on non-UTF-8 locales (e.g. Windows CP1252)."""
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except UnicodeEncodeError:
            sys.stdout.write(text.encode("ascii", errors="backslashreplace").decode("ascii"))
            sys.stdout.flush()


def cmd_scrub(args: argparse.Namespace) -> int:
    _emit_share_intent_reminder()
    try:
        terms = _load_client_terms(args)
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        return _emit_error(exc, as_json=args.json)
    out = scrub_file(Path(args.file), terms)
    strict_warn_fail = bool(out["status"] == "CLEAN" and getattr(args, "strict", False) and out.get("warn_count", 0) > 0)
    if strict_warn_fail:
        out["status"] = "WARNINGS"
    if args.json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        if out["status"] == "CLEAN":
            label = "0 SECRETS DETECTED"
        elif out["status"] == "WARNINGS":
            label = "WARNINGS"
        else:
            label = out["status"]
        print(f"[{label}] Privacy Scrub: {out['file']} — {out['block_count']} block(s), {out['warn_count']} warning(s)")
        for f in out["findings"]:
            loc = f" {f['path']}" if f.get("path") else ""
            print(f"  - {f['severity']} [{f['code']}]{loc}: {f['message']}")
        card = out.get("privacy_audit_card") or {}
        if card:
            print("  Privacy Audit Card (review in 30s before publishing):")
            print(f"    Manifest domains: {card.get('manifest_domains') or ['(none)']}")
            if card.get("manifest_local_services"):
                print(f"    Local services:   {card['manifest_local_services']}")
            print(f"    All hosts found:  {card.get('all_hosts_found') or ['(none)']}")
            print(f"    Packages:         {card.get('manifest_packages') or ['(none)']}")
            print(f"    Env vars:         {card.get('manifest_env_vars') or ['(none)']}")
            print("  Notice (publisher responsibility — not legal clearance):")
            print("    - ghostspec scrub is assistive only; review every line above before sharing.")
            print("    - Publish only tools you own or have authority to share (check employer/client IP & NDAs).")
            print("    - Do not clone third-party products in breach of ToS/trademarks/trade secrets; specs do not clear patents.")
    if out["status"] != "CLEAN":
        return 1
    return 0


def cmd_extract_signals(args: argparse.Namespace) -> int:
    _emit_share_intent_reminder()
    repo = Path(args.repo)
    if not repo.is_dir():
        print(f"Error: {args.repo!r} is not a directory", file=sys.stderr)
        return 2
    include_excerpts = bool(args.include_excerpts) and not bool(args.counts_only)
    terms: list[str] = []
    if include_excerpts:
        try:
            terms = _load_client_terms(args)
        except (ValueError, OSError, UnicodeDecodeError) as exc:
            return _emit_error(exc)
    print(json.dumps(
        extract_signals(repo, max_commits=args.max_commits, client_terms=terms, counts_only=not include_excerpts),
        indent=2,
        allow_nan=False,
    ))
    return 0


def cmd_compile_brief(args: argparse.Namespace) -> int:
    res = _load_valid_spec(args.file, "Refusing to compile brief for invalid spec")
    if res is None:
        return 1
    try:
        answers = _load_answers(args.answers)
        brief = compile_behavioral_brief(res["_spec"], answers, spec_sha256=res["sha256"])
        rendered = dumps_json_exact(brief, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            _write_text_no_symlink(Path(args.output), rendered)
        else:
            _write_stdout_utf8(rendered)
    except (ValueError, OSError) as exc:
        return _emit_error(exc)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        answers = _load_answers(args.answers)
        receipt = verify_trace_file(args.file, args.trace, answers=answers)
    except (ValueError, OSError) as exc:
        if not args.json:
            return _emit_error(exc, as_json=False)
        receipt = error_receipt(str(exc) or type(exc).__name__)

    if args.json:
        print(dumps_json_exact(receipt, indent=2, ensure_ascii=False))
    else:
        if receipt.get("error"):
            print(f"[FAIL] Verify: {receipt['error']}")
        else:
            manual_neg = int(receipt.get("prose_negatives_manual_total", 0))
            manual_note = (
                f" ({manual_neg} prose negative(s) require manual review)"
                if manual_neg > 0
                else ""
            )
            print(
                f"[{receipt['status']}] Verify {receipt['spec_id']} (v{receipt['schema_version']}, adapter={receipt['adapter']}) — "
                f"{receipt['passed_count']}/{receipt['active_count']} active fixture(s) passed, "
                f"{len(receipt['skipped_by_choice'])} skipped by choice{manual_note}"
            )
            for warn_msg in receipt.get("warnings") or []:
                print(f"  ! WARN: {warn_msg}")
            for sk in receipt["skipped_by_choice"]:
                print(f"  ~ SKIP {sk['id']}: {sk['reason']}")
            for r in receipt["results"]:
                neg_info = f", negatives={r['negatives_checked']}" if r["kind"] == "sequence" else f", manual_prose_negatives={r.get('prose_negatives_manual', 0)}"
                print(f"  - {r['status']} {r['id']} ({r['kind']}, evidence={r['evidence']}, checks={r['checks_passed']}{neg_info})")
                for err_msg in r["errors"]:
                    print(f"      * {err_msg}")
    return 0 if receipt["status"] == "PASS" else 1


def cmd_run_sandboxed(args: argparse.Namespace) -> int:
    cmd = list(args.command)
    if not cmd and not args.dry_run_grants:
        print("Error: provide a command to execute after -- (or pass --dry-run-grants).", file=sys.stderr)
        return 2
    res = _load_valid_spec(args.file, "Refusing to launch sandbox: spec failed validation")
    if res is None:
        return 1
    try:
        answers = _load_answers(args.answers)
        return run_sandboxed(
            res["_spec"],
            cmd,
            answers=answers,
            allow_localhost=args.allow_localhost,
            allow_isolated_loopback=args.allow_isolated_loopback,
            keep_dir=args.keep_dir,
            dry_run_grants=args.dry_run_grants,
            stage=args.stage,
            timeout=args.timeout,
            spec_sha256=res["sha256"],
            require_grant_sha256=args.require_grant_sha256,
        )
    except (ValueError, OSError) as exc:
        return _emit_error(exc)


def cmd_render(args: argparse.Namespace) -> int:
    res = _load_valid_spec(args.file, "Refusing to render invalid spec")
    if res is None:
        return 1
    try:
        md = render_markdown(res["_spec"])
        if args.output:
            _write_text_no_symlink(Path(args.output), md)
        else:
            _write_stdout_utf8(md)
    except (ValueError, OSError) as exc:
        return _emit_error(exc)
    return 0


MAX_FMT_INPUT_BYTES = 262_144


def cmd_fmt(args: argparse.Namespace) -> int:
    if args.in_place and args.output:
        return _emit_error(ValueError("Cannot combine --in-place and --output."))
    try:
        raw, exceeded = read_bounded(args.file, max_bytes=MAX_FMT_INPUT_BYTES, label="Spec path")
        if exceeded:
            raise ValueError(f"Input file exceeds {MAX_FMT_INPUT_BYTES} bytes formatting limit.")
        parsed = load_json_strict(raw.decode("utf-8"))
        check_json_budget(parsed)
    except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
        return _emit_error(exc)

    try:
        formatted = format_spec_json(parsed, minify=args.minify)
        formatted_bytes = formatted.encode("utf-8")
        min_formatted = formatted if args.minify else format_spec_json(parsed, minify=True)
        min_bytes = formatted_bytes if args.minify else min_formatted.encode("utf-8")
    except (ValueError, UnicodeEncodeError) as exc:
        return _emit_error(ValueError(f"Could not encode formatted JSON as strict UTF-8: {exc}"))

    min_len = len(min_bytes.rstrip(b"\n"))
    raw_too_big = len(formatted_bytes) > MAX_RAW_SPEC_BYTES
    min_too_big = min_len > MAX_MINIFIED_SPEC_BYTES
    ws_inflated = (not args.minify) and any(
        f["code"] == "WHITESPACE_INFLATION" for f in check_text_hygiene(formatted, "$raw")
    )
    if raw_too_big or min_too_big:
        if not args.minify and len(min_bytes) <= MAX_RAW_SPEC_BYTES and not min_too_big:
            orig_len = len(formatted_bytes)
            formatted = min_formatted
            formatted_bytes = min_bytes
            print(
                f"[ghostspec] Pretty-printed output ({orig_len} bytes) exceeded {MAX_RAW_SPEC_BYTES}-byte raw limit; "
                f"falling back to compact minified format ({len(formatted_bytes)} bytes).",
                file=sys.stderr,
            )
        else:
            return _emit_error(
                ValueError(
                    f"Formatted spec exceeds size limits (raw {len(min_bytes)}/{MAX_RAW_SPEC_BYTES} bytes, "
                    f"minified {min_len}/{MAX_MINIFIED_SPEC_BYTES} bytes); refusing to write."
                )
            )
    elif ws_inflated and not any(
        f["code"] == "WHITESPACE_INFLATION" for f in check_text_hygiene(min_formatted, "$raw")
    ):
        formatted = min_formatted
        formatted_bytes = min_bytes
        print(
            f"[ghostspec] Pretty-printed output triggered WHITESPACE_INFLATION (deep indentation); "
            f"falling back to compact minified format ({len(formatted_bytes)} bytes).",
            file=sys.stderr,
        )

    if args.check:
        if raw == formatted_bytes:
            return 0
        print(
            f"[ghostspec] {args.file} needs formatting ({len(raw)} -> {len(formatted_bytes)} bytes).",
            file=sys.stderr,
        )
        return 1

    target_str = args.file if args.in_place else args.output
    if target_str:
        write_mode = 0o644
        if args.in_place and os.name != "nt":
            try:
                st = os.lstat(target_str)
                if stat.S_ISREG(st.st_mode):
                    write_mode = stat.S_IMODE(st.st_mode) & 0o777
            except OSError:
                pass
        try:
            write_atomic_file_nofollow(Path(target_str), formatted_bytes, mode=write_mode, force=True, create_parents=True)
        except (ValueError, OSError) as exc:
            return _emit_error(exc)
        budget_note = (
            f"within {MAX_RAW_SPEC_BYTES}-byte raw & {MAX_MINIFIED_SPEC_BYTES}-byte minified limits"
            if len(formatted_bytes) <= MAX_RAW_SPEC_BYTES and min_len <= MAX_MINIFIED_SPEC_BYTES
            else f"raw {len(formatted_bytes)}/{MAX_RAW_SPEC_BYTES}, minified {min_len}/{MAX_MINIFIED_SPEC_BYTES}"
        )
        print(
            f"[ghostspec] Formatted {target_str}: {len(raw)} -> {len(formatted_bytes)} bytes ({budget_note}).",
            file=sys.stderr,
        )
    else:
        _write_stdout_utf8(formatted)
    return 0


def cmd_publish_static(args: argparse.Namespace) -> int:
    _emit_share_intent_reminder()
    # Step 1: Single-read offline validation first (never sends package names before local gates pass)
    res = _load_valid_spec(args.file, "Refusing to publish invalid spec", need_raw=True)
    if res is None:
        return 1
    # Step 2: Mandatory local privacy scrub on the EXACT same validated snapshot
    try:
        terms = _load_client_terms(args)
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        return _emit_error(exc)
    scrub_findings = scrub_structured_json(res["_spec"], terms)
    scrub_blocks = [f for f in scrub_findings if f["severity"] == "BLOCK"]
    scrub_warns = [f for f in scrub_findings if f["severity"] != "BLOCK"]
    if scrub_blocks:
        print(f"Refusing to publish spec failing privacy scrub ({len(scrub_blocks)} block(s)).", file=sys.stderr)
        return 1
    for wf in scrub_warns:
        loc = f" {wf['path']}" if wf.get("path") else ""
        print(f"[ghostspec] Scrub warning [{wf['code']}]{loc}: {wf['message']}", file=sys.stderr)
    # Step 3: Optional online package triage AFTER local validation and privacy scrub pass
    if args.online:
        pkg_reports, pkg_findings = verify_packages_online(res["_spec"])
        pkg_blocks = [f for f in pkg_findings if f["severity"] == "BLOCK"]
        if pkg_blocks:
            print(f"Refusing to publish spec failing online package check ({len(pkg_blocks)} block(s)).", file=sys.stderr)
            return 1
        if any(pr.get("policy_result") == "INCOMPLETE" for pr in pkg_reports):
            print("[INCOMPLETE] Refusing to publish: online package verification was incomplete.", file=sys.stderr)
            return 3
    try:
        info = publish_static_bundle(res["_spec"], res["_raw_bytes"], Path(args.out), force=args.force)
    except (ValueError, OSError) as exc:
        return _emit_error(exc)
    print(json.dumps(info, indent=2, allow_nan=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    passthrough_cmd: list[str] = []
    if raw_argv and raw_argv[0] == "run-sandboxed" and "--" in raw_argv:
        sep = raw_argv.index("--")
        passthrough_cmd = raw_argv[sep + 1 :]
        raw_argv = raw_argv[:sep]

    ap = argparse.ArgumentParser(prog="ghostspec", description="Ghostspec v0.2 — Share what works.")
    ap.add_argument("--version", action="version", version=f"ghostspec {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate canonical Ghostspec v0.1/v0.2 + fail-closed security gates")
    p_val.add_argument("file")
    p_val.add_argument("--online", action="store_true", help="Verify reference packages live via fixed registries + OSV.dev")
    p_val.add_argument("--json", action="store_true")
    p_val.set_defaults(func=cmd_validate)

    p_fet = sub.add_parser("fetch", help="Download a published spec over https (no redirects, 65,536 bytes / 64 KiB raw cap) and write it only if its SHA-256 matches")
    p_fet.add_argument("url", help="https:// URL of the hosted .ghostspec.json")
    p_fet.add_argument("--sha256", required=True, help="Expected SHA-256 (64 hex) shown next to the spec; mismatch writes nothing")
    p_fet.add_argument("-o", "--output", required=True, help="New local destination file")
    p_fet.add_argument("--timeout", type=float, default=DEFAULT_FETCH_TIMEOUT_SECS, help="Whole-download timeout in seconds (default: 15)")
    p_fet.add_argument("--force", action="store_true", help="Replace an existing destination file")
    p_fet.add_argument("--json", action="store_true")
    p_fet.set_defaults(func=cmd_fetch)

    p_scr = sub.add_parser("scrub", help="Run local creator privacy/secret/PII scrub + Privacy Audit Card")
    p_scr.add_argument("file")
    p_scr.add_argument("--client-terms", default="", help="Comma-separated internal/client terms to assert absent")
    p_scr.add_argument("--client-terms-file", default="", help="Local file of private client/internal terms (newline or comma separated; keeps terms out of shell history)")
    p_scr.add_argument("--strict", action="store_true", help="Exit non-zero on WARN findings as well as BLOCK findings")
    p_scr.add_argument("--json", action="store_true")
    p_scr.set_defaults(func=cmd_scrub)

    p_ext = sub.add_parser("extract-signals", help="Mine local repo for gotcha/doc counts (default counts-only; --include-excerpts opt-in)")
    p_ext.add_argument("repo")
    p_ext.add_argument("--max-commits", type=int, default=60)
    p_ext.add_argument("--client-terms", default="", help="Comma-separated internal/client terms to redact when --include-excerpts is enabled")
    p_ext.add_argument("--client-terms-file", default="", help="Local file of private client/internal terms to redact when --include-excerpts is enabled")
    p_ext.add_argument("--include-excerpts", action="store_true", help="Explicitly emit redacted local excerpts, commits, annotations, and dep names")
    p_ext.add_argument("--counts-only", action="store_true", help="Explicit counts-only mode (default)")
    p_ext.set_defaults(func=cmd_extract_signals)

    p_br = sub.add_parser("compile-brief", help="Compile validated spec + answers into behavioral build brief")
    p_br.add_argument("file")
    p_br.add_argument("--answers", default="", help="JSON string or file path with adaptation_slot answers")
    p_br.add_argument("-o", "--output", default="", help="Optional output file path")
    p_br.set_defaults(func=cmd_compile_brief)

    p_ver = sub.add_parser("verify", help="Deterministically grade an adopter JSON observation trace offline against active fixtures")
    p_ver.add_argument("file", help="Validated Ghostspec v0.1 or v0.2 JSON file")
    p_ver.add_argument("trace", help="Adopter JSON trace file (<= 2 MiB)")
    p_ver.add_argument("--answers", default="", help="JSON string or file path with adaptation_slot answers")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=cmd_verify)

    p_run = sub.add_parser("run-sandboxed", help="Allocate private 0700 dirs, print exact grants, strip env, run under macOS Seatbelt or Linux bubblewrap")
    p_run.add_argument("file")
    p_run.add_argument("--answers", default="", help="JSON string or file path with adaptation_slot answers")
    p_run.add_argument("--stage", action="append", default=[], help="Copy a file or directory into the sandbox workspace before exec (SRC or SRC:DEST_REL; repeatable, symlinks rejected)")
    p_run.add_argument("--allow-localhost", action="store_true", help="macOS only: allow localhost:* loopback bind/inbound/outbound (host loopback reachable)")
    p_run.add_argument("--allow-isolated-loopback", action="store_true", help="Linux only: allow guest-only loopback sockets inside --unshare-net (host loopback unreachable)")
    p_run.add_argument("--keep-dir", action="store_true", help="Keep allocated workspace directory after exit")
    p_run.add_argument("--dry-run-grants", action="store_true", help="Print proposed grants to stdout and exit without executing command")
    p_run.add_argument("--require-grant-sha256", default=None, help="Abort unless computed Grant Approval SHA-256 matches this approved dry-run digest")
    p_run.add_argument("--timeout", type=float, default=300.0, help="Timeout in seconds for the sandboxed command (default: 300)")
    p_run.set_defaults(func=cmd_run_sandboxed)

    p_ren = sub.add_parser("render", help="Render validated Ghostspec as Markdown")
    p_ren.add_argument("file")
    p_ren.add_argument("-o", "--output", default="")
    p_ren.set_defaults(func=cmd_render)

    p_fmt = sub.add_parser("fmt", help="Format a .ghostspec.json into a compact, readable layout (LF line endings) to save byte budget")
    p_fmt.add_argument("file")
    p_fmt.add_argument("-i", "--in-place", action="store_true", help="Atomically rewrite the file in place")
    p_fmt.add_argument("-o", "--output", default="", help="Write formatted output to a file path")
    p_fmt.add_argument("--minify", action="store_true", help="Emit minimal JSON with no extra whitespace")
    p_fmt.add_argument("--check", action="store_true", help="Exit 1 if the file is not already canonically formatted")
    p_fmt.set_defaults(func=cmd_fmt)

    p_pub = sub.add_parser("publish-static", help="Validate, privacy-scrub, and generate atomic static sharing bundle (index.html, JSON, <id>.md, SHA256SUMS)")
    p_pub.add_argument("file")
    p_pub.add_argument("--out", required=True, help="Output directory for static bundle")
    p_pub.add_argument("--client-terms", default="", help="Comma-separated internal/client terms to assert absent before publishing")
    p_pub.add_argument("--client-terms-file", default="", help="Local file of private client/internal terms to assert absent before publishing")
    p_pub.add_argument("--online", action="store_true", help="Run online package verification after local validation and privacy scrub")
    p_pub.add_argument("--force", action="store_true", help="POSIX only: atomically replace an unmodified identified Ghostspec bundle (refused on Windows or unrecognized directories)")
    p_pub.set_defaults(func=cmd_publish_static)

    args = ap.parse_args(raw_argv)
    args.command = passthrough_cmd
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
