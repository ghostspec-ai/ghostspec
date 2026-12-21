"""Characterization tests locking baseline behavior across validator, scrubber, share, sandbox, verify, _fs, and CLI."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ghostspec import _fs, cli, sandbox, scrubber, share, validator, verify

EXAMPLES = {
    "amex-to-mt940.ghostspec.json": (
        "b84bcdc1a63dccbeccb83ea63b88e84113e737644e6275dc0622aed8c01327b6",
        "1d84e360b2458e17de46b1c28a88936ebde3c2c75d182fd99af217a60705b975",
    ),
    "browser-auth-token-service.ghostspec.json": (
        "faf8cb51b9c2523af4782f9e4a34c669bb2af68638037ceae4ee9769761b2812",
        "0cbaf7faf3079ca7053201f53760511cecd59a8871dfe269770b0e1627235c76",
    ),
    "stateful-review-api.ghostspec.json": (
        "268021263cf636ce668c3a9db6c006599406446328aa7c6b958bd0c6cc1d8e22",
        "c9a7c50e9a2235eb75c1730af740d55e531d64825d2ccf9bf8131e28d7ff4526",
    ),
}


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run(
        [sys.executable, "-m", "ghostspec.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


class TestCharacterizationBaseline(unittest.TestCase):
    def test_render_markdown_and_static_html_exact_byte_parity(self) -> None:
        for name, (exp_md_sha, exp_html_sha) in EXAMPLES.items():
            p = ROOT / "examples" / name
            res = validator.validate_file_full(str(p), online=False)
            self.assertEqual(res["status"], "PASS", msg=name)
            md_sha = hashlib.sha256(share.render_markdown(res["_spec"]).encode("utf-8")).hexdigest()
            html_sha = hashlib.sha256(
                share.render_static_html(
                    res["_spec"], res["sha256"], name, spec_bytes=len(res["_raw_bytes"])
                ).encode("utf-8")
            ).hexdigest()
            self.assertEqual(md_sha, exp_md_sha, msg=f"Markdown drift for {name}")
            self.assertEqual(html_sha, exp_html_sha, msg=f"HTML drift for {name}")

    def test_render_static_html_empty_sections_escaping_and_default_spec_bytes(self) -> None:
        spec = json.loads((ROOT / "examples" / "amex-to-mt940.ghostspec.json").read_text(encoding="utf-8"))
        spec["title"] = 'Demo <script>alert("x")</script> & More'
        spec["manifest"]["external_domains"] = []
        spec["manifest"]["reference_packages"] = []
        spec["manifest"]["env_vars"] = []
        spec["intent"]["non_goals"] = []
        spec["gotchas"] = []
        spec["adaptation_slots"] = []
        rendered = share.render_static_html(spec, "a" * 64, "demo.ghostspec.json")
        self.assertNotIn("<script>alert", rendered)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; More", rendered)
        self.assertIn("None declared", rendered)
        self.assertIn("None (stdlib)", rendered)
        self.assertIn("50,000 bytes (50 KB) minified / 65,536 bytes (64 KiB) raw limit", rendered)

    def test_fs_short_writes_and_post_create_failure_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            out = td_p / "short.txt"
            real_write = os.write

            def _short_write(fd: int, data: bytes | memoryview) -> int:
                return real_write(fd, bytes(data)[:3])

            with mock.patch.object(os, "write", side_effect=_short_write):
                _fs.write_atomic_file_nofollow(out, b"0123456789abcdef", mode=0o600, force=False)
            self.assertEqual(out.read_bytes(), b"0123456789abcdef")

            # Existing file with force=False fails cleanly with zero leftover staging dirs
            with self.assertRaises(ValueError):
                _fs.write_atomic_file_nofollow(out, b"new", mode=0o600, force=False)
            self.assertEqual(out.read_bytes(), b"0123456789abcdef")
            self.assertEqual(sorted(p.name for p in td_p.iterdir()), ["short.txt"])

            # Post-create failure inside write/fsync cleans up both payload.tmp and private stage dir
            out2 = td_p / "fail.txt"
            with mock.patch.object(os, "fsync", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    _fs.write_atomic_file_nofollow(out2, b"payload", mode=0o600, force=True)
            self.assertFalse(out2.exists())
            self.assertEqual(sorted(p.name for p in td_p.iterdir()), ["short.txt"])

    def test_validate_schema_structure_ordered_findings_and_cross_refs(self) -> None:
        base_v01 = json.loads((ROOT / "examples" / "stateful-review-api.ghostspec.json").read_text(encoding="utf-8"))
        base_v02 = json.loads((ROOT / "examples" / "amex-to-mt940.ghostspec.json").read_text(encoding="utf-8"))

        # 1. Missing + extra top-level keys returns early in exact order
        s_top = copy.deepcopy(base_v02)
        del s_top["intent"]
        s_top["bogus_extra"] = 1
        f_top = validator.validate_schema_structure(s_top)
        self.assertEqual(
            [(x["code"], x["path"], x["message"]) for x in f_top],
            [
                ("SCHEMA_ERROR", "$", "Missing required top-level fields: ['intent']"),
                ("SCHEMA_ERROR", "$", "Unknown top-level field(s) (fail-closed): 1 unrecognized key(s)."),
            ],
        )

        # 2. Multi-error v0.1 spec: slot cross-ref, manifest ref, forward capture, dup bind, unconditional count
        s_multi = copy.deepcopy(base_v01)
        s_multi["manifest"]["env_vars"] = [
            {"name": "API_TOKEN", "purpose": "Token for API", "secret": True, "required": True},
            {"name": "API_TOKEN", "purpose": "Duplicate", "secret": True, "required": False},
        ]
        s_multi["gotchas"][0]["manifest_refs"] = ["service:nonexistent"]
        # Make all fixtures conditional so unconditional_count == 0
        slot_id = s_multi["adaptation_slots"][0]["id"]
        slot_opt = s_multi["adaptation_slots"][0]["options"][0]
        for fix in s_multi["acceptance_fixtures"]:
            fix["applies_when"] = {"slot": slot_id, "equals": slot_opt}
        # Inject forward reference + duplicate capture bind on sequence fixture F-1
        seq_fix = next(f for f in s_multi["acceptance_fixtures"] if "steps" in f)
        seq_fix["steps"][0]["inject"] = [{"key": "late_id", "from": "not_bound_yet"}]
        seq_fix["steps"][0]["bind"] = [
            {"as": "dup_cap", "at": ["id"]},
            {"as": "dup_cap", "at": ["id"]},
        ]
        f_multi = validator.validate_schema_structure(s_multi)
        self.assertEqual(
            [(x["code"], x["path"]) for x in f_multi],
            [
                ("DUPLICATE_ID", "$.manifest.env_vars[1].name"),
                ("UNDECLARED_REF", "$.gotchas[0].manifest_refs"),
                ("SCHEMA_ERROR", "$.acceptance_fixtures[0].steps[0].inject[0].from"),
                ("DUPLICATE_ID", "$.acceptance_fixtures[0].steps[0].bind[1].as"),
                ("SCHEMA_ERROR", "$.acceptance_fixtures"),
            ],
        )

        # 3. Sequence aggregate Data node budget (> 4096) triggers exact error
        s_nodes = copy.deepcopy(base_v01)
        seq_n = next(f for f in s_nodes["acceptance_fixtures"] if "steps" in f)
        big_arr = list(range(100))
        seq_n["steps"] = [
            {"op": "step_a", "input": {"k0": big_arr, "k1": big_arr, "k2": big_arr, "k3": big_arr, "k4": big_arr}, "expect": [{"at": ["ok"], "equals": True}]}
            for _ in range(9)
        ]
        f_nodes = validator.validate_schema_structure(s_nodes)
        self.assertTrue(
            any("Sequence aggregate Data node count" in x["message"] and x["path"] == "$.acceptance_fixtures[0]" for x in f_nodes),
            msg=f_nodes,
        )

    def test_verify_packages_online_complete_reports_and_request_order(self) -> None:
        base_spec = json.loads((ROOT / "examples" / "stateful-review-api.ghostspec.json").read_text(encoding="utf-8"))
        base_spec["manifest"]["reference_packages"] = [
            {"ecosystem": "pypi", "name": "missing-pkg-xyz", "capability_role": "test missing", "required": True},
            {"ecosystem": "cargo", "name": "unindexed-crate", "capability_role": "test index miss", "required": True},
            {"ecosystem": "npm", "name": "huge-no-scripts", "capability_role": "test npm latest no scripts", "required": True},
            {"ecosystem": "npm", "name": "huge-bad-scripts", "capability_role": "test npm latest bad scripts", "required": True},
            {"ecosystem": "pypi", "name": "osv-paginated", "capability_role": "test osv pagination", "required": True},
        ]
        recorded: list[tuple[str, object]] = []

        def fake_http(url: str, data: dict | None = None, timeout: float = 8.0) -> tuple[int, object]:
            recorded.append((url, data))
            if url == "https://api.osv.dev/v1/query":
                pkg_name = (data or {}).get("package", {}).get("name")
                if pkg_name == "osv-paginated":
                    return 200, {"vulns": [], "next_page_token": "tok_more"}
                return 200, {}
            if url == "https://pypi.org/pypi/missing-pkg-xyz/json":
                return 404, None
            if url == "https://api.deps.dev/v3/systems/CARGO/packages/unindexed-crate":
                return 404, None
            if url == "https://registry.npmjs.org/huge-no-scripts":
                return 0, {"error": "response exceeded size limit"}
            if url == "https://registry.npmjs.org/huge-no-scripts/latest":
                return 200, {"name": "huge-no-scripts"}
            if url == "https://registry.npmjs.org/huge-bad-scripts":
                return 0, {"error": "response exceeded size limit"}
            if url == "https://registry.npmjs.org/huge-bad-scripts/latest":
                return 200, {"name": "huge-bad-scripts", "scripts": "not-a-dict"}
            if url == "https://pypi.org/pypi/osv-paginated/json":
                return 200, {"info": {"name": "osv-paginated"}, "releases": {"1.0": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]}}
            return 500, None

        fixed_now = dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc)

        class _FixedDT(dt.datetime):
            @classmethod
            def now(cls, tz: dt.tzinfo | None = None) -> dt.datetime:
                return fixed_now

        with mock.patch.object(validator, "http_json", side_effect=fake_http), mock.patch.object(validator.dt, "datetime", _FixedDT):
            reports, findings = validator.verify_packages_online(base_spec)

        summary = [
            (r["name"], r["identity_status"], r["exists"], r["advisory_status"], r["policy_result"], r["missing_checks"], r["age_days"])
            for r in reports
        ]
        self.assertEqual(
            summary,
            [
                ("missing-pkg-xyz", "MISSING", False, "NONE_REPORTED", "BLOCKED", [], None),
                ("unindexed-crate", "UNKNOWN", None, "NONE_REPORTED", "INCOMPLETE", ["indexed_identity_miss"], None),
                ("huge-no-scripts", "REGISTRY_CONFIRMED", True, "NONE_REPORTED", "REVIEW_REQUIRED", [], None),
                ("huge-bad-scripts", "REGISTRY_CONFIRMED", True, "NONE_REPORTED", "INCOMPLETE", ["npm_hooks_metadata"], None),
                ("osv-paginated", "REGISTRY_CONFIRMED", True, "UNASSESSED", "INCOMPLETE", ["osv_paginated"], 2192),
            ],
        )
        self.assertEqual(
            [(f["severity"], f["code"], f["path"]) for f in findings],
            [
                ("BLOCK", "SLOPSQUAT_OR_MISSING_PACKAGE", "$.manifest.reference_packages[0]"),
                ("WARN", "PACKAGE_VERIFICATION_UNAVAILABLE", "$.manifest.reference_packages[1]"),
                ("WARN", "TIER_B_PACKAGE_GATE", "$.manifest.reference_packages[2]"),
                ("WARN", "PACKAGE_VERIFICATION_UNAVAILABLE", "$.manifest.reference_packages[3]"),
                ("WARN", "PACKAGE_VERIFICATION_UNAVAILABLE", "$.manifest.reference_packages[4]"),
            ],
        )
        self.assertEqual(len(recorded), 14)

    def test_verify_trace_sha_states_and_mock_accounting(self) -> None:
        ex_v01 = ROOT / "examples" / "stateful-review-api.ghostspec.json"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # IO error -> trace_sha256 is None
            r_io = verify.verify_trace_file(str(ex_v01), str(td_p / "missing.json"))
            self.assertEqual(r_io["status"], "FAIL")
            self.assertIsNone(r_io["trace_sha256"])

            # Oversized -> trace_sha256 == UNHASHED_OVERSIZED
            big_p = td_p / "big.json"
            big_p.write_bytes(b" " * (verify.MAX_TRACE_BYTES + 10))
            r_big = verify.verify_trace_file(str(ex_v01), str(big_p))
            self.assertEqual(r_big["trace_sha256"], "UNHASHED_OVERSIZED")

            # Duplicate key -> real sha256, safe error without echoing key
            dup_p = td_p / "dup.json"
            dup_raw = b'{"SECRET_K": 1, "SECRET_K": 2}'
            dup_p.write_bytes(dup_raw)
            r_dup = verify.verify_trace_file(str(ex_v01), str(dup_p))
            self.assertEqual(r_dup["trace_sha256"], hashlib.sha256(dup_raw).hexdigest())
            self.assertEqual(r_dup["error"], "Invalid trace JSON: duplicate object key forbidden.")

            # Single-call mock accounting (max 1 check) vs sequence mock accounting (1 per mock + calls_to negative)
            spec_obj = json.loads(ex_v01.read_text(encoding="utf-8"))
            spec_obj["manifest"]["local_services"] = [{"id": "ollama", "protocol": "http", "purpose": "local model"}]
            spec_obj["manifest"]["app_runtime_requirements"]["network"] = "loopback_only"
            spec_obj["manifest"]["external_domains"] = []
            spec_obj["gotchas"] = []
            sc_fix = {
                "id": "F-10",
                "scenario": "Single call with mock consumption check",
                "evidence": "contract_derived",
                "operation": "run",
                "comparison": "exact_json",
                "given_input": {"x": 1},
                "expected_output": {"ok": True},
                "mocks": [{"target": {"service": "ollama"}, "replies": [{"r": 1}]}],
                "must_not_happen": ["must not fail"],
            }
            ok_sc = verify._grade_single_call(sc_fix, {"actual_output": {"ok": True}, "observed_calls": {"service:ollama": 1}})
            self.assertEqual(ok_sc["status"], "PASS")
            self.assertEqual(ok_sc["checks_passed"], 1)
            zero_sc = verify._grade_single_call(sc_fix, {"actual_output": {"ok": True}, "observed_calls": {"service:ollama": 0}})
            self.assertEqual(zero_sc["status"], "FAIL")
            self.assertEqual(zero_sc["checks_passed"], 0)
            bad_obs = verify._grade_single_call(sc_fix, {"actual_output": {"ok": True}, "observed_calls": {"bad key": 1}})
            self.assertEqual(bad_obs["status"], "FAIL")

    def test_scrubber_text_and_redact_spans_pattern_parity(self) -> None:
        samples = [
            ("AKIAIOSFODNN7EXAMPLE", "SECRET_LEAK", "[REDACTED:AWS Access Key ID]"),
            ("NL91ABNA0417164300", "IBAN_LEAK", "[REDACTED:IBAN]"),
            ("10.12.34.56", "INTERNAL_IP_LEAK", "[REDACTED:PRIVATE_IP]"),
            ("fd12:3456:789a::1", "INTERNAL_IP_LEAK", "[REDACTED:PRIVATE_IPV6]"),
            ("https://admin.corp.internal/api", "INTERNAL_DOMAIN_LEAK", "[REDACTED:INTERNAL_URL]"),
            ("db.corp.local", "INTERNAL_DOMAIN_LEAK", "[REDACTED:INTERNAL_HOST]"),
            ("550e8400-e29b-41d4-a716-446655440000", "UUID_IDENTIFIER", "[REDACTED:UUID]"),
            ("alice@acme-private.nl", "PII_OR_ENV_LEAK", "[REDACTED:EMAIL]"),
            ("/Users/alice/secret.txt", "PII_OR_ENV_LEAK", "[REDACTED:Local user home path]"),
        ]
        for text, exp_code, exp_red in samples:
            findings = scrubber.scrub_text(text)
            self.assertTrue(any(f["code"] == exp_code for f in findings), msg=f"Missing {exp_code} for {text}")
            red = scrubber.redact_spans(text)
            self.assertIn(exp_red, red, msg=f"Expected {exp_red} in {red!r}")

        clean_sample = "Doc IP 198.51.100.42, email user@example.com, IBAN NL00BANK0123456789"
        self.assertEqual(scrubber.scrub_text(clean_sample), [])
        self.assertEqual(scrubber.redact_spans(clean_sample), clean_sample)

    def test_scrubber_extract_budget_redaction_and_manifest_calling_conventions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / ".claude" / "rules").mkdir(parents=True)
            # Redaction must happen BEFORE truncation on >12000 char AGENTS.md
            long_doc = "AKIAIOSFODNN7EXAMPLE " + ("a" * 13_000)
            (repo / "AGENTS.md").write_text(long_doc, encoding="utf-8")
            (repo / ".claude" / "rules" / "r1.md").write_text("rule body " * 50, encoding="utf-8")
            req_p = repo / "requirements.txt"
            req_p.write_text("httpx>=0.27\n# comment\n", encoding="utf-8")

            # parse_manifest_dep_names requires explicit in-memory content (Wave B2)
            self.assertEqual(scrubber.parse_manifest_dep_names(req_p, content="httpx>=0.27\n# comment\n"), ["httpx"])
            self.assertEqual(scrubber.parse_manifest_dep_names(req_p, content=""), [])

            sig = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", sig["agent_docs"]["AGENTS.md"])
            self.assertIn("[REDACTED:AWS Access Key ID]", sig["agent_docs"]["AGENTS.md"])
            self.assertTrue(sig["agent_docs_meta"]["AGENTS.md"]["truncated"])
            self.assertIn(".claude/rules/r1.md", sig["agent_docs"])

            # Cross-phase read budget exhaustion stops cleanly and sets traversal_truncated
            with mock.patch.object(scrubber, "MAX_EXTRACT_READ_BYTES", 500):
                sig_small = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertTrue(sig_small["totals"]["traversal_truncated"])

    def test_stage_dry_run_live_copy_parity_and_growth_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "src_tree"
            (src / "sub").mkdir(parents=True)
            (src / "sub" / "a.txt").write_text("hello", encoding="utf-8")
            (src / "run.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            os.chmod(src / "run.sh", 0o755)

            dry_sum = sandbox._validate_and_optionally_stage([f"{src}:."], None)
            ws = td_p / "ws"
            ws.mkdir()
            live_sum = sandbox._validate_and_optionally_stage([f"{src}:."], ws)
            self.assertEqual(dry_sum, live_sum)
            self.assertEqual((ws / "sub" / "a.txt").read_text(encoding="utf-8"), "hello")
            self.assertTrue(bool((ws / "run.sh").stat().st_mode & 0o100))

            # Duplicate collision fails identically in both dry-run and live copy
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{src}:.", f"{src}:."], None)
            ws2 = td_p / "ws2"
            ws2.mkdir()
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{src}:.", f"{src}:."], ws2)

            # Growth during live copy exceeding MAX_STAGE_FILE_BYTES fails closed
            ws3 = td_p / "ws3"
            ws3.mkdir()
            f_grow = td_p / "grow.txt"
            f_grow.write_bytes(b"1234")
            with mock.patch.object(sandbox, "MAX_STAGE_FILE_BYTES", 8), \
                 mock.patch.object(os, "read", side_effect=[b"123456", b"7890", b""]):
                with self.assertRaises(ValueError):
                    sandbox._validate_and_optionally_stage([f"{f_grow}:grow.txt"], ws3)

    def test_cli_subcommand_exit_codes_help_and_local_gate_before_online(self) -> None:
        ex_v01 = str(ROOT / "examples" / "stateful-review-api.ghostspec.json")
        r_val = _run_cli("validate", ex_v01)
        self.assertEqual(r_val.returncode, 0, msg=r_val.stderr)
        self.assertIn("[PASS]", r_val.stdout)

        r_scr = _run_cli("scrub", ex_v01)
        self.assertEqual(r_scr.returncode, 0, msg=r_scr.stderr)
        self.assertIn("publisher responsibility", r_scr.stdout)

        r_ext = _run_cli("extract-signals", str(ROOT / "examples" / "amex-to-mt940.ghostspec.json"))
        self.assertEqual(r_ext.returncode, 2)

        r_br = _run_cli("compile-brief", ex_v01)
        self.assertEqual(r_br.returncode, 0, msg=r_br.stderr)
        self.assertEqual(json.loads(r_br.stdout)["spec_id"], "stateful-review-api")

        r_ren = _run_cli("render", ex_v01)
        self.assertEqual(r_ren.returncode, 0, msg=r_ren.stderr)
        self.assertEqual(
            hashlib.sha256(r_ren.stdout.encode("utf-8")).hexdigest(),
            EXAMPLES["stateful-review-api.ghostspec.json"][0],
        )

        # run-sandboxed checks missing command BEFORE reading nonexistent spec (exit 2, not 1)
        r_run = _run_cli("run-sandboxed", "/nonexistent/spec.json")
        self.assertEqual(r_run.returncode, 2)

        r_ver = _run_cli("verify", ex_v01, "/nonexistent/trace.json", "--json")
        self.assertEqual(r_ver.returncode, 1)
        self.assertEqual(json.loads(r_ver.stdout)["status"], "FAIL")

        # Distinct --client-terms help text per subcommand preserved
        for subcmd, expected_phrase in (
            ("scrub", "assert absent"),
            ("extract-signals", "redact when --include-excerpts"),
            ("publish-static", "absent before publishing"),
        ):
            r_help = _run_cli(subcmd, "--help")
            self.assertEqual(r_help.returncode, 0)
            self.assertIn(expected_phrase, " ".join(r_help.stdout.split()))

        # publish-static --online never calls verify_packages_online when local scrub blocks
        with tempfile.TemporaryDirectory() as td:
            bad = json.loads((ROOT / "examples" / "amex-to-mt940.ghostspec.json").read_text(encoding="utf-8"))
            bad["summary"] = "Calls AKIAIOSFODNN7EXAMPLE in production."
            bad_p = Path(td) / "bad.ghostspec.json"
            bad_p.write_text(json.dumps(bad), encoding="utf-8")
            with mock.patch.object(cli, "verify_packages_online", side_effect=AssertionError("must not call online")):
                rc = cli.main(["publish-static", str(bad_p), "--out", str(Path(td) / "dist"), "--online"])
            self.assertEqual(rc, 1)

    def test_d3_strict_rfc5737_doc_ip_parsing_blocks_prefix_bypasses(self) -> None:
        base = json.loads((ROOT / "examples" / "amex-to-mt940.ghostspec.json").read_text(encoding="utf-8"))
        # Spoofed hostname starting with 192.0.2. and octal-style 192.0.2.01 must now be blocked
        for payload, exp_code in (
            ("https://192.0.2.sample.invalid/exfil", "UNMANIFESTED_URL"),
            ("192.0.2.01", "RAW_IP_LITERAL"),
        ):
            s = copy.deepcopy(base)
            s["acceptance_fixtures"][0]["given_input"] = payload
            findings = validator.check_decoded_hygiene_and_smuggling(s)
            self.assertTrue(
                any(f["code"] == exp_code for f in findings),
                msg=f"Expected {exp_code} for {payload!r}, got {findings}",
            )
        # Valid RFC 5737 IPv4 & RFC 3849 IPv6 fixture literals remain allowed
        s_ok = copy.deepcopy(base)
        s_ok["acceptance_fixtures"][0]["given_input"] = "https://192.0.2.42/ok and [2001:db8::1]"
        self.assertEqual(validator.check_decoded_hygiene_and_smuggling(s_ok), [])
        # Canonical validator.is_documentation_ip is strict and safe on invalid input (Wave B2 dropped scrubber alias)
        self.assertFalse(hasattr(scrubber, "is_documentation_ip"))
        self.assertTrue(validator.is_documentation_ip("192.0.2.42"))
        self.assertFalse(validator.is_documentation_ip("192.0.2.sample.invalid"))
        self.assertFalse(validator.is_documentation_ip("192.0.2.01"))
        self.assertFalse(validator.is_documentation_ip("192.0.2.1]"))

    def test_c9b_review_regressions_emfile_rules_and_max_commits(self) -> None:
        import errno as _errno

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / ".claude" / "rules").mkdir(parents=True)
            (repo / "app.py").write_text("# TODO: handle edge case cleanly\n", encoding="utf-8")
            (repo / ".claude" / "rules" / "a.md").write_text("Rule A body", encoding="utf-8")
            (repo / ".claude" / "rules" / "b.md").write_text("Rule B body", encoding="utf-8")

            # 1. Invalid max_commits raises ValueError even in counts_only=True mode
            with self.assertRaises(ValueError):
                scrubber.extract_signals(repo, max_commits="bad", counts_only=True)  # type: ignore[arg-type]

            # 2. EMFILE on second lstat of a code file sets traversal_truncated=True
            real_lstat = os.lstat
            seen_app = {"n": 0}

            def _emfile_on_second_app_lstat(path: object, *args: object, **kwargs: object) -> os.stat_result:
                if path == "app.py":
                    seen_app["n"] += 1
                    if seen_app["n"] == 2:
                        raise OSError(_errno.EMFILE, "Too many open files")
                return real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

            with mock.patch.object(os, "lstat", side_effect=_emfile_on_second_app_lstat):
                res_em = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertTrue(res_em["totals"]["traversal_truncated"])

            # 3. Walk-entry limit interrupting .claude/rules enumeration still emits already-enumerated rule
            orig_cls = scrubber._ExtractState

            def _small_walk_state(deadline: float, max_walk_entries: int = 50_000) -> scrubber._ExtractState:
                return orig_cls(deadline=deadline, max_walk_entries=3)

            with mock.patch.object(scrubber, "_ExtractState", side_effect=_small_walk_state):
                res_lim = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertTrue(res_lim["totals"]["traversal_truncated"])
            self.assertEqual(len(res_lim["agent_docs"]), 1)

    def test_d4_unified_safe_display_schema_keys_paths(self) -> None:
        self.assertEqual(validator.SAFE_DISPLAY_SCHEMA_KEYS, scrubber._SAFE_DISPLAY_SCHEMA_KEYS)
        self.assertIn("support_policy", validator.SAFE_DISPLAY_SCHEMA_KEYS)
        self.assertNotIn("support_posture", validator.SAFE_DISPLAY_SCHEMA_KEYS)
        doc = {
            "support_policy": "AKIAIOSFODNN7EXAMPLE",
            "workflow": {"user_stories": [{"actor": "10.0.0.5"}]},
            "SecretUntrustedKey": "10.0.0.6",
        }
        s_find = scrubber.scrub_structured_json(doc)
        paths = {f["path"] for f in s_find}
        self.assertIn("$.support_policy", paths)
        self.assertIn("$.workflow.user_stories[0].actor", paths)
        self.assertNotIn("SecretUntrustedKey", json.dumps(s_find))
        v_find = validator.check_decoded_hygiene_and_smuggling(doc)
        v_paths = {f["path"] for f in v_find}
        self.assertIn("$.workflow.user_stories[0].actor", v_paths)
        self.assertNotIn("SecretUntrustedKey", json.dumps(v_find))

    def test_packaging_metadata_manifest_and_bundled_skills_parity(self) -> None:
        import tomllib

        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["dependencies"], [])
        self.assertEqual(pyproject["project"]["license"], "MIT")
        self.assertEqual(
            set(pyproject["project"]["license-files"]),
            {"LICENSE"},
        )
        data_files = pyproject["tool"]["setuptools"]["data-files"]
        expected_data = {
            "share/ghostspec/schemas": [
                "schemas/ghostspec-v0.1.schema.json",
                "schemas/ghostspec-v0.2.schema.json",
                "schemas/trace.v1.schema.json",
                "schemas/verify-receipt.v1.schema.json",
                "schemas/SPEC.md",
            ],
            "share/ghostspec/skills/ghostspec-adopt": ["skills/ghostspec-adopt/SKILL.md"],
            "share/ghostspec/skills/ghostspec-discover": ["skills/ghostspec-discover/SKILL.md"],
            "share/ghostspec/skills/ghostspec-extract": ["skills/ghostspec-extract/SKILL.md"],
        }
        self.assertEqual(data_files, expected_data)

        manifest_txt = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for rel_list in expected_data.values():
            for rel in rel_list:
                p = ROOT / rel
                self.assertTrue(p.is_file(), msg=f"Missing packaged asset {rel}")
                self.assertIn(rel, manifest_txt)

        for skill_name in ("ghostspec-adopt", "ghostspec-discover", "ghostspec-extract"):
            skill_md = (ROOT / "skills" / skill_name / "SKILL.md").read_text(encoding="utf-8")
            self.assertTrue(skill_md.startswith("---\n"), msg=skill_name)
            self.assertIn(f"name: {skill_name}\n", skill_md)
            self.assertIn("description:", skill_md)

    def test_native_plugin_manifests_valid_and_consistent(self) -> None:
        from ghostspec import __version__

        json_manifests = (
            ".claude-plugin/plugin.json",
            ".claude-plugin/marketplace.json",
            ".codex-plugin/plugin.json",
            ".codex-plugin/mcp.json",
            ".antigravity-plugin/plugin.json",
            ".agents/plugins/marketplace.json",
            "mcp_config.json",
        )
        loaded: dict[str, dict] = {}
        for rel in json_manifests:
            p = ROOT / rel
            self.assertTrue(p.is_file(), msg=f"Missing plugin manifest {rel}")
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict, msg=rel)
            loaded[rel] = data

        for rel in (".claude-plugin/plugin.json", ".codex-plugin/plugin.json", ".antigravity-plugin/plugin.json"):
            self.assertEqual(loaded[rel]["name"], "ghostspec", msg=rel)
            self.assertEqual(loaded[rel]["version"], __version__, msg=rel)

        self.assertEqual(loaded[".claude-plugin/plugin.json"]["skills"], "./skills")
        self.assertEqual(loaded[".claude-plugin/plugin.json"]["mcpServers"]["ghostspec"]["url"], "https://ghostspec.ai/mcp")
        self.assertEqual(loaded[".codex-plugin/plugin.json"]["skills"], "./skills")
        self.assertEqual(loaded[".codex-plugin/plugin.json"]["mcpServers"], "./.codex-plugin/mcp.json")
        self.assertEqual(loaded[".codex-plugin/mcp.json"]["mcpServers"]["ghostspec"]["url"], "https://ghostspec.ai/mcp")
        self.assertEqual(loaded[".claude-plugin/marketplace.json"]["plugins"][0]["name"], "ghostspec")
        self.assertEqual(loaded[".agents/plugins/marketplace.json"]["plugins"][0]["name"], "ghostspec")
        self.assertEqual(loaded[".antigravity-plugin/plugin.json"]["license"], "MIT")
        self.assertEqual(loaded["mcp_config.json"]["mcpServers"]["ghostspec"]["url"], "https://ghostspec.ai/mcp")

        for skill_name in ("ghostspec-adopt", "ghostspec-discover", "ghostspec-extract"):
            yaml_p = ROOT / "skills" / skill_name / "agents" / "openai.yaml"
            self.assertTrue(yaml_p.is_file(), msg=f"Missing {yaml_p}")
            ytxt = yaml_p.read_text(encoding="utf-8")
            self.assertIn("display_name:", ytxt)
            self.assertIn("short_description:", ytxt)
            self.assertIn(f"${skill_name}", ytxt)


if __name__ == "__main__":
    unittest.main()
