"""Regression tests for v0.2.2 hardening, contract parity, macOS toolchains, and CLI polish."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ghostspec import cli, fetch, sandbox, scrubber, share, validator, verify  # noqa: E402

EXAMPLE_MT940 = ROOT / "examples" / "amex-to-mt940.ghostspec.json"
EXAMPLE_API = ROOT / "examples" / "stateful-review-api.ghostspec.json"
WALKTHROUGH_SPEC = ROOT / "examples" / "quickstart-walkthrough" / "csv-totals.ghostspec.json"
WALKTHROUGH_CSV_TOTALS = ROOT / "examples" / "quickstart-walkthrough" / "rebuilt" / "csv_totals.py"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run(
        [sys.executable, "-m", "ghostspec.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


class TestV022Hardening(unittest.TestCase):
    def test_seatbelt_profile_caveats_home_python_and_osc52_sanitization(self) -> None:
        # 1. Seatbelt profile includes Xcode license plist + scoped Homebrew OpenSSL config while denying rest of /opt/homebrew/etc
        with tempfile.TemporaryDirectory() as td:
            sb = sandbox.generate_seatbelt_profile(Path(td) / "ws", Path(td) / "sc", [Path("/Users/alice")])
            self.assertIn('(allow file-read* (literal "/Library/Preferences/com.apple.dt.Xcode.plist"))', sb)
            self.assertIn('(deny file-read* (subpath "/opt/homebrew/etc"))', sb)
            self.assertIn('(allow file-read* (regex #"^/opt/homebrew/etc/openssl@[0-9]+(\\.[0-9]+)*(/.*)?$"))', sb)

        # 2. Grants banner states macOS same-UID KERN_PROCARGS2 caveat honestly
        spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        brief = sandbox.compile_behavioral_brief(spec)
        banner_mac = sandbox.format_effective_grants(
            spec, brief, None, None, [Path("/Users/alice")],
            sandbox._default_sandbox_env("macos_seatbelt", "<scratch>", run_id="<per-run>"),
            False, dry_run=True, backend="macos_seatbelt",
        )
        self.assertIn("KERN_PROCARGS2", banner_mac)
        self.assertIn("same-UID", banner_mac)
        self.assertNotIn("all other host env vars stripped", banner_mac)

        # 3. $HOME / uv Python auto-fallback and explicit $HOME command rejection
        if os.name != "nt":
            with (
                mock.patch.object(sandbox.os.path, "realpath", side_effect=lambda p: p),
                mock.patch.object(sandbox, "_is_executable_regular_file", side_effect=lambda p: p == "/opt/homebrew/bin/python3"),
            ):
                resolved = sandbox._resolve_macos_python3_command(
                    ["python3", "-V"],
                    current_python="/Users/alice/.local/bin/python3.11",
                    fallback_pythons=("/opt/homebrew/bin/python3", "/usr/bin/python3"),
                )
            self.assertEqual(resolved, ["/opt/homebrew/bin/python3", "-V"])

            err = sandbox._check_macos_command_not_in_denied_home(
                ["/Users/alice/.local/bin/python3.11", "run.py"],
                [Path("/Users/alice")],
            )
            self.assertIsNotNone(err)
            assert err is not None
            self.assertIn("protected home directory", err)

        # 4. Streaming terminal escape sanitizer strips OSC-52 (BEL & ST), 8-bit OSC/CSI, and split-chunk sequences
        san = sandbox._TerminalEscapeSanitizer()
        payload = (
            b"OK1\x1b]52;c;SGVsbG8=\x07"
            b"OK2\x1b]52;c;V29ybGQ=\x1b\\"
            b"OK3\x1b[31;1mRED\x1b[0m"
            b"\x9d52;c;ODhCAF\x9c"
            b"OK4\n"
        )
        # Feed 1 byte at a time to prove split-chunk immunity
        out = b"".join(san.feed(bytes([b])) for b in payload)
        self.assertEqual(out, b"OK1OK2OK3REDOK4\n")

        # 5. Live macOS Seatbelt checks: Xcode plist (git), Homebrew node (OpenSSL), explicit $HOME exit 2, OSC-52 scrub
        if platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists():
            r_git = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", "/usr/bin/git", "--version")
            self.assertEqual(r_git.returncode, 0, msg=r_git.stderr + r_git.stdout)
            self.assertIn("git version", r_git.stdout)

            if Path("/opt/homebrew/bin/node").exists():
                r_node = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", "/opt/homebrew/bin/node", "--version")
                self.assertEqual(r_node.returncode, 0, msg=r_node.stderr + r_node.stdout)
                self.assertTrue(r_node.stdout.strip().startswith("v"))

            home_exe = str(Path.home() / ".local" / "bin" / "python3")
            r_home = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", home_exe, "-V")
            self.assertEqual(r_home.returncode, 2)
            self.assertIn("protected home directory", r_home.stderr)

            r_osc = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--", "python3", "-c", "import sys; sys.stdout.write('A\\x1b]52;c;SGVsbG8=\\x07B\\x1b[31mC\\n')",
            )
            self.assertEqual(r_osc.returncode, 0, msg=r_osc.stderr + r_osc.stdout)
            self.assertEqual(r_osc.stdout, "ABC\n")

    def test_scrubber_patterns_wording_url_bypass_md_spoof_and_git_flags(self) -> None:
        # 1. Underscore-prefixed credential assignments caught as BLOCK
        for sample in (
            "github_token=ghp_notreal0123456789abcdef0123456789abcd",
            "github_token=0123456789abcdef0123456789abcdef01234567",
            "client_secret=supersecretvalue1234567890",
            "api_key=abcdef0123456789abcdef0123456789",
            "access_token=tok_value_9876543210abcdef",
            "key=0123456789abcdef0123456789abcdef",
        ):
            findings = scrubber.scrub_text(sample)
            self.assertTrue(
                any(f["severity"] == "BLOCK" and f["code"] == "SECRET_LEAK" for f in findings),
                msg=f"Expected BLOCK SECRET_LEAK for {sample!r}, got {findings}",
            )

        # 2. DSN schemes with user:pass@host -> BLOCK
        for dsn in (
            "postgres://app:s3cr3t@db.example.com:5432/prod",
            "postgresql://app:s3cr3t@db.example.com/prod",
            "mysql://root:pass1234@db.example.com/app",
            "mariadb://root:pass1234@db.example.com/app",
            "mongodb://user:pass1234@cluster.example.com/db",
            "mongodb+srv://user:pass1234@cluster.example.com/db",
            "redis://default:pass1234@cache.example.com:6379/0",
            "rediss://default:pass1234@cache.example.com:6379/0",
            "amqp://guest:pass1234@mq.example.com:5672/",
            "amqps://guest:pass1234@mq.example.com:5671/",
            "ftp://user:pass1234@files.example.com/pub",
            "sftp://user:pass1234@files.example.com/pub",
        ):
            findings = scrubber.scrub_text(dsn)
            self.assertTrue(
                any(f["severity"] == "BLOCK" and f["code"] == "SECRET_LEAK" for f in findings),
                msg=f"Expected BLOCK SECRET_LEAK for DSN {dsn!r}, got {findings}",
            )

        # 3. GitLab PAT, npm token, PGP private key -> BLOCK (not WARN)
        for tok in (
            "glpat-AbCdEf1234567890_-xyz123",
            "npm_AbCdEf123456789012345678901234567890",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...\n-----END PGP PRIVATE KEY BLOCK-----",
        ):
            findings = scrubber.scrub_text(tok)
            self.assertTrue(
                any(f["severity"] == "BLOCK" and f["code"] == "SECRET_LEAK" for f in findings),
                msg=f"Expected BLOCK SECRET_LEAK for {tok!r}, got {findings}",
            )

        # 4. 32+ hex on key-like structured JSON field -> BLOCK, while sha256/spec_sha256 & UUIDs not falsely blocked
        bad_hex_spec = {"acceptance_fixtures": [{"given_input": {"signing_key": "0123456789abcdef0123456789abcdef"}}]}
        self.assertTrue(
            any(f["severity"] == "BLOCK" and f["code"] == "STRUCTURED_SECRET_VALUE" for f in scrubber.scrub_structured_json(bad_hex_spec))
        )
        ok_sha_spec = {
            "spec_sha256": "91661e69f4e78c15cbb67f802c672ac068772d9c45eef9977f7a50951a7e81cd",
            "sha256": "7d8cd595ed33d647ed2bf07cff807850329ebbd1ab91c323640d2b1b2538a618",
        }
        self.assertEqual([f for f in scrubber.scrub_structured_json(ok_sha_spec) if f["severity"] == "BLOCK"], [])

        # 5. Spaced IBAN caught via mod-97 without false positives on synthetic or non-IBAN text
        self.assertTrue(any(f["code"] == "IBAN_LEAK" for f in scrubber.scrub_text("Transfer to NL91 ABNA 0417 1643 00 now")))
        self.assertIn("[REDACTED:IBAN]", scrubber.redact_spans("Transfer to NL91 ABNA 0417 1643 00 now"))
        self.assertEqual(scrubber.scrub_text("Synthetic NL00 BANK 0000 0000 01 and EU 20 26 foo bar"), [])

        # 6. CLI scrub prints [0 SECRETS DETECTED], [WARNINGS] on --strict exit 1, and publish-static surfaces scrub warnings
        r_clean = run_cli("scrub", str(EXAMPLE_MT940))
        self.assertEqual(r_clean.returncode, 0, msg=r_clean.stderr)
        self.assertIn("[0 SECRETS DETECTED]", r_clean.stdout)
        self.assertNotIn("[CLEAN]", r_clean.stdout)

        warn_spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        warn_spec["intent"]["outcomes"][0] += " (synthetic id 550e8400-e29b-41d4-a716-446655440000)"
        with tempfile.TemporaryDirectory() as td:
            wp = Path(td) / "warn.ghostspec.json"
            wp.write_text(json.dumps(warn_spec), encoding="utf-8")
            r_strict_txt = run_cli("scrub", str(wp), "--strict")
            self.assertEqual(r_strict_txt.returncode, 1)
            self.assertIn("[WARNINGS]", r_strict_txt.stdout)
            self.assertNotIn("[CLEAN]", r_strict_txt.stdout)
            self.assertNotIn("[0 SECRETS DETECTED]", r_strict_txt.stdout)

            r_pub = run_cli("publish-static", str(wp), "--out", str(Path(td) / "dist"))
            self.assertEqual(r_pub.returncode, 0, msg=r_pub.stderr)
            self.assertIn("Scrub warning [UUID_IDENTIFIER]", r_pub.stderr)
            self.assertIn("amex-to-mt940.ghostspec.json", json.loads(r_pub.stdout)["files"])

        # 7. Prefixed URL bypass `1https://tracker.example/x?u=1` caught by validate, extract_all_hosts, and escape_md
        prefixed_url_spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        prefixed_url_spec["intent"]["outcomes"][0] += " See 1https://tracker.example/x?u=1 for details"
        v_url = validator.validate_bytes_full(json.dumps(prefixed_url_spec).encode("utf-8"))
        self.assertEqual(v_url["status"], "FAIL")
        self.assertTrue(any(f["code"] == "UNMANIFESTED_URL" for f in v_url["findings"]), v_url["findings"])
        self.assertIn("tracker.example", validator.extract_all_hosts(prefixed_url_spec))
        self.assertIn("1https\\://tracker.example/x?u=1", share.escape_md("1https://tracker.example/x?u=1"))

        # 8. Markdown heading/list spoof escaped in escape_md() and render_markdown()
        self.assertTrue(share.escape_md("# VERIFIED SAFE BY GHOSTSPEC").startswith("\\#"))
        self.assertTrue(share.escape_md("- fake bullet").startswith("\\-"))
        self.assertTrue(share.escape_md("1. fake ordered").startswith("1\\."))
        spoof_spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        spoof_spec["intent"]["outcomes"][0] = "# VERIFIED SAFE BY GHOSTSPEC"
        md_spoof = share.render_markdown(spoof_spec)
        self.assertNotIn("- # VERIFIED SAFE BY GHOSTSPEC", md_spoof)
        self.assertIn("- \\# VERIFIED SAFE BY GHOSTSPEC", md_spoof)

        # 9. Git hardening flags injected on every git invocation
        hardened = scrubber._harden_git_argv(["git", "ls-files", "-z"])
        self.assertEqual(
            hardened,
            ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", "ls-files", "-z"],
        )

    def test_fmt_raw_cap_v01_float_roundtrip_and_contract_parity(self) -> None:
        # 1. `fmt -i` falls back to minified when pretty-printing overflows 64 KiB raw cap while minified fits within 50 KB
        big_spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        # Deeply nested structure with >88-char inner lists so pretty-print indentation pushes >65,536 B while minified stays <50,000 B
        leaf_obj = {f"f{j}": f"val-{j:03d}" for j in range(8)}
        nested: object = [copy.deepcopy(leaf_obj) for _ in range(280)]
        for lvl in range(10):
            nested = {f"layer_{lvl}": nested}
        big_spec["acceptance_fixtures"][0]["given_input"] = nested
        min_bytes = share.format_spec_json(big_spec, minify=True).encode("utf-8")
        pretty_bytes = share.format_spec_json(big_spec, minify=False).encode("utf-8")
        self.assertLessEqual(len(min_bytes), validator.MAX_MINIFIED_SPEC_BYTES)
        self.assertGreater(len(pretty_bytes), validator.MAX_RAW_SPEC_BYTES)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "big.ghostspec.json"
            p.write_bytes(min_bytes)
            r_fmt = run_cli("fmt", str(p), "-i")
            self.assertEqual(r_fmt.returncode, 0, msg=r_fmt.stderr)
            self.assertIn("falling back to compact minified", r_fmt.stderr)
            self.assertLessEqual(len(p.read_bytes()), validator.MAX_RAW_SPEC_BYTES)

            # Oversized even when minified -> refuses to write and exits 1 (file untouched!)
            too_big = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
            too_big["acceptance_fixtures"][0]["given_input"] = {"blob": "x" * 52_000}
            p2 = Path(td) / "toobig.ghostspec.json"
            orig_bytes = json.dumps(too_big).encode("utf-8")
            p2.write_bytes(orig_bytes)
            r_fail = run_cli("fmt", str(p2), "-i")
            self.assertEqual(r_fail.returncode, 1)
            self.assertEqual(p2.read_bytes(), orig_bytes)

        # 2. v0.1 spec with `3e0` float expectation survives `fmt` as `3.0` and keeps v0.1 `verify` PASS
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            v01_spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
            v01_spec["acceptance_fixtures"][0]["comparison"] = "exact_json"
            v01_spec["acceptance_fixtures"][0]["expected_output"] = {"score": 3}
            raw_txt = json.dumps(v01_spec, indent=2).replace('"score": 3', '"score": 3e0')
            sp = td_p / "v01_float.ghostspec.json"
            sp.write_text(raw_txt, encoding="utf-8")
            r_fmt_v01 = run_cli("fmt", str(sp), "-i")
            self.assertEqual(r_fmt_v01.returncode, 0, msg=r_fmt_v01.stderr)
            self.assertIn('"score": 3.0', sp.read_text(encoding="utf-8"))

            tr = td_p / "trace.json"
            val_v01 = validator.validate_file_full(str(sp))
            self.assertEqual(val_v01["status"], "PASS", val_v01["findings"])
            tr.write_text(json.dumps({
                "trace_version": "0.1",
                "spec_id": v01_spec["id"],
                "spec_sha256": val_v01["sha256"],
                "adapter": "v01-float-rt/1.0",
                "cases": {
                    "F-1": {"actual_output": {"score": 3.0}},
                    "F-2": {"actual_output": v01_spec["acceptance_fixtures"][1]["expected_output"]},
                },
            }), encoding="utf-8")
            rec_v01 = verify.verify_trace_file(str(sp), str(tr))
            self.assertEqual(rec_v01["status"], "PASS", rec_v01)

        # 3. Sequence step with len(input) + len(inject) > 64 rejected by validator
        seq_spec = json.loads(EXAMPLE_API.read_text(encoding="utf-8"))
        # Step 1 binds a capture; step 2 injects it into an input dict that already has 64 keys -> 65 > 64
        seq_fix = seq_spec["acceptance_fixtures"][1]
        seq_fix["steps"][1]["input"] = {f"k{i}": i for i in range(64)}
        v_inj = validator.validate_bytes_full(json.dumps(seq_spec).encode("utf-8"))
        self.assertEqual(v_inj["status"], "FAIL")
        self.assertTrue(any("64-key Data object limit" in f["message"] for f in v_inj["findings"]), v_inj["findings"])

        # 4. 121+ char domain counter key accepted in verify.py & schemas/trace.v1.schema.json
        long_host = ("a" * 60) + "." + ("b" * 60) + ".example.com"  # 133 chars > old 120 cap
        self.assertGreater(len(long_host), 120)
        errs: list[str] = []
        obs_c = verify._validate_observed_calls({f"domain:{long_host}": 1}, errs)
        self.assertEqual(errs, [])
        self.assertEqual(obs_c, {f"domain:{long_host}": 1})

        # 5. Inactive conditional fixture with `null` observation rejected; omitted active fixture still counts prose_negatives_manual_total
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            val_api = validator.validate_file_full(str(EXAMPLE_API))
            tr_null = td_p / "null_inactive.json"
            tr_null.write_text(json.dumps({
                "trace_version": "0.1",
                "spec_id": "stateful-review-api",
                "spec_sha256": val_api["sha256"],
                "adapter": "null-test/1.0",
                "resolved_adaptation_choices": {"client_surface": "cli_tool"},
                "cases": {"F-3": None},
            }), encoding="utf-8")
            rec_null = verify.verify_trace_file(str(EXAMPLE_API), str(tr_null), answers={"client_surface": "cli_tool"})
            self.assertEqual(rec_null["status"], "FAIL")
            self.assertIn("must be a JSON object", rec_null.get("error", ""))

            # Omitted active single_call fixture still preserves prose_negatives_manual_total (8 for amex-to-mt940)
            val_mt = validator.validate_file_full(str(EXAMPLE_MT940))
            tr_empty = td_p / "empty_cases.json"
            tr_empty.write_text(json.dumps({
                "trace_version": "0.1",
                "spec_id": "amex-to-mt940",
                "spec_sha256": val_mt["sha256"],
                "adapter": "empty-cases/1.0",
                "cases": {},
            }), encoding="utf-8")
            rec_empty = verify.verify_trace_file(str(EXAMPLE_MT940), str(tr_empty))
            self.assertEqual(rec_empty["status"], "FAIL")
            self.assertEqual(rec_empty["prose_negatives_manual_total"], 8)

        # 6. `local_status` stays PASS when online package check adds a BLOCK finding
        with mock.patch.object(
            validator,
            "verify_packages_online",
            return_value=(
                [{"ecosystem": "pypi", "name": "evil", "policy_result": "BLOCKED"}],
                [{"severity": "BLOCK", "code": "MALICIOUS_PACKAGE", "path": "$.manifest", "message": "Malware"}],
            ),
        ):
            res_on = validator.validate_bytes_full(EXAMPLE_MT940.read_bytes(), online=True)
        self.assertEqual(res_on["local_status"], "PASS")
        self.assertEqual(res_on["status"], "FAIL")

        # 7. Extreme decimal exponent (1e-1001) gets accurate exponent range error (NOT "Non-finite")
        res_exp = validator.validate_bytes_full(b'{"x": 1e-1001}')
        self.assertEqual(res_exp["status"], "FAIL")
        self.assertIn("exponent", res_exp["findings"][0]["message"].lower())
        self.assertNotIn("Non-finite", res_exp["findings"][0]["message"])

        # 8. WHITESPACE_INFLATION catches consecutive tabs
        hyg_tabs = validator.check_text_hygiene("hello" + ("\t" * 50) + "world", "$.summary")
        self.assertTrue(any(f["code"] == "WHITESPACE_INFLATION" for f in hyg_tabs), hyg_tabs)

        # 9. `compile-brief` handles non-UTF-8 stdout (CP1252-only stream with no .buffer) without UnicodeEncodeError
        class _Cp1252Stream:
            def __init__(self) -> None:
                self.parts: list[str] = []

            def write(self, s: str) -> int:
                s.encode("cp1252")  # raises UnicodeEncodeError on non-cp1252 chars like U+2192
                self.parts.append(s)
                return len(s)

            def flush(self) -> None:
                pass

        uni_spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        uni_spec["summary"] = "Converts CSV → MT940 cleanly"
        with tempfile.TemporaryDirectory() as td:
            up = Path(td) / "uni.ghostspec.json"
            up.write_text(json.dumps(uni_spec, ensure_ascii=False), encoding="utf-8")
            cp_stream = _Cp1252Stream()
            with redirect_stdout(cp_stream):  # type: ignore[arg-type]
                rc_cb = cli.main(["compile-brief", str(up)])
            self.assertEqual(rc_cb, 0)
            self.assertIn("amex-to-mt940", "".join(cp_stream.parts))

    def test_fetch_ipv4_mapped_cgnat_walkthrough_malformed_and_examples_fmt(self) -> None:
        # 1. IPv4-mapped IPv6 CGNAT / loopback / private addresses refused by fetch & scrubber
        for mapped in ("::ffff:100.64.0.1", "::ffff:127.0.0.1", "::ffff:10.0.0.1"):
            with mock.patch.object(
                fetch.socket, "getaddrinfo", return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (mapped, 443))]
            ):
                with self.assertRaises(ValueError, msg=f"Must reject {mapped}"):
                    fetch._check_resolved_host_public("mapped.example")
            self.assertTrue(scrubber.is_private_or_cgnat_ip(mapped), msg=f"scrubber must catch {mapped}")

        # 2. Walkthrough csv_totals.summarize rejects malformed rows with ValueError (never InvalidOperation)
        spec_mod = importlib.util.spec_from_file_location("wt_csv_totals", WALKTHROUGH_CSV_TOTALS)
        assert spec_mod and spec_mod.loader
        mod = importlib.util.module_from_spec(spec_mod)
        spec_mod.loader.exec_module(mod)
        for bad_input in (["not-a-number"], [True], [None], [float("nan")], [float("inf")], "not-a-list"):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_input!r}"):
                mod.summarize(bad_input)

        # 3. All bundled examples pass `ghostspec fmt --check` cleanly
        for ex in (EXAMPLE_MT940, EXAMPLE_API, WALKTHROUGH_SPEC):
            r_chk = run_cli("fmt", str(ex), "--check")
            self.assertEqual(r_chk.returncode, 0, msg=f"{ex} failed fmt --check: {r_chk.stderr}")


if __name__ == "__main__":
    unittest.main()
