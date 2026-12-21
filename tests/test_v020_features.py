from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ghostspec import _fs, cli, fetch, sandbox, scrubber, share, validator, verify  # noqa: E402

EXAMPLE_API = ROOT / "examples" / "stateful-review-api.ghostspec.json"
EXAMPLE_MT940 = ROOT / "examples" / "amex-to-mt940.ghostspec.json"


class TestV020Features(unittest.TestCase):
    def test_version_and_cli_import_without_pwd(self) -> None:
        """Issue #1: CLI must start cleanly when Unix-only `pwd` is unavailable."""
        code = (
            "import sys; sys.modules['pwd'] = None; "
            "from ghostspec import cli, __version__; "
            "assert __version__ == '0.2.1'; "
            "print('OK')"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_windows_sandbox_backend_prints_wsl_hint(self) -> None:
        """Issue #1 / #5: run-sandboxed on Windows fails cleanly with exact WSL 2 guidance."""
        err = io.StringIO()
        with mock.patch.object(sandbox.platform, "system", return_value="Windows"), redirect_stderr(err):
            resolved = sandbox._resolve_sandbox_backend(False, False)
        self.assertIsNone(resolved)
        self.assertIn("OS sandboxing is not supported natively on Windows", err.getvalue())
        self.assertIn("WSL 2", err.getvalue())
        self.assertIn("bubblewrap", err.getvalue())

    def test_oversized_raw_and_minified_validate_reporting(self) -> None:
        """Issues #4 & #6: validate reports real file size, exact overage, untruncated sentinel, and minified cap."""
        with tempfile.TemporaryDirectory() as td:
            # 1. Raw file > 65,536 bytes (e.g. 71,787 bytes)
            big = Path(td) / "big.ghostspec.json"
            payload = b"{" + (b" " * 71_785) + b"}"
            self.assertEqual(len(payload), 71_787)
            big.write_bytes(payload)

            res = validator.validate_file_full(str(big))
            self.assertEqual(res["status"], "FAIL")
            self.assertEqual(res["bytes"], 71_787)
            self.assertEqual(res["sha256"], "UNHASHED_OVERSIZED")
            self.assertIsNone(res["minified_bytes"])
            self.assertIn("71787 bytes", res["findings"][0]["message"])
            self.assertIn(f"{71_787 - validator.MAX_RAW_SPEC_BYTES} bytes", res["findings"][0]["message"])

            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(["validate", str(big)])
            self.assertEqual(rc, 1)
            txt = out.getvalue()
            self.assertIn("71787 bytes", txt)
            self.assertIn("sha256:UNHASHED_OVERSIZED", txt)
            self.assertNotIn("UNHASHED_OVE)", txt)

            # 2. Raw <= 65,536 bytes BUT minified > 50,000 bytes -> BLOCK [SIZE_EXCEEDED]
            over_min = Path(td) / "over_min.ghostspec.json"
            min_obj = {"pad": "x" * 51_000}
            raw_over_min = json.dumps(min_obj, separators=(",", ":")).encode("utf-8")
            self.assertLess(len(raw_over_min), validator.MAX_RAW_SPEC_BYTES)
            self.assertGreater(len(raw_over_min), validator.MAX_MINIFIED_SPEC_BYTES)
            over_min.write_bytes(raw_over_min)
            res_min = validator.validate_file_full(str(over_min))
            self.assertEqual(res_min["status"], "FAIL")
            self.assertEqual(res_min["minified_bytes"], len(raw_over_min))
            self.assertTrue(any(f["code"] == "SIZE_EXCEEDED" and "minified limit" in f["message"] for f in res_min["findings"]))

            # 3. Pretty-formatted valid spec between 50,001 and 65,536 raw bytes with minified <= 50,000 PASSES
            spec = json.loads(EXAMPLE_API.read_text(encoding="utf-8"))
            spec["schema_version"] = "0.2"
            spec["workflow"]["data_model"] = [
                {
                    "entity": f"Entity{i}",
                    "fields": [
                        {
                            "name": f"field_{j}",
                            "type": "enum",
                            "values": ["alpha", "beta", "gamma", "delta"],
                            "invariants": f"Deterministic invariant {i}-{j} for entity field validation.",
                        }
                        for j in range(1, 14)
                    ],
                }
                for i in range(1, 14)
            ]
            padded = (json.dumps(spec, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            self.assertGreater(len(padded), validator.MAX_MINIFIED_SPEC_BYTES)
            self.assertLessEqual(len(padded), validator.MAX_RAW_SPEC_BYTES)
            padded_p = Path(td) / "readable.ghostspec.json"
            padded_p.write_bytes(padded)
            res_pad = validator.validate_file_full(str(padded_p))
            self.assertEqual(res_pad["status"], "PASS", res_pad["findings"])
            self.assertLessEqual(res_pad["minified_bytes"], validator.MAX_MINIFIED_SPEC_BYTES)

    def test_validate_prints_full_64_char_sha256_and_minified_budget_on_pass(self) -> None:
        """Issues #6 & #11: validate prints full 64-hex SHA-256 and minified/50000 byte budget on PASS."""
        expected_sha = hashlib.sha256(EXAMPLE_MT940.read_bytes()).hexdigest()
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["validate", str(EXAMPLE_MT940)])
        self.assertEqual(rc, 0)
        line = out.getvalue().splitlines()[0]
        self.assertIn(f"sha256:{expected_sha}", line)
        self.assertIn("/50000 minified", line)

        out_json = io.StringIO()
        with redirect_stdout(out_json):
            rc_j = cli.main(["validate", str(EXAMPLE_MT940), "--json"])
        self.assertEqual(rc_j, 0)
        parsed = json.loads(out_json.getvalue())
        self.assertEqual(parsed["sha256"], expected_sha)
        self.assertIsInstance(parsed["minified_bytes"], int)
        self.assertLess(parsed["minified_bytes"], parsed["bytes"])

    def test_fmt_compacts_readable_spec_with_lf_preserves_mode_and_round_trips(self) -> None:
        """Issue #6: ghostspec fmt writes compact readable LF JSON, preserves POSIX mode on -i, and checks cleanly."""
        spec = json.loads(EXAMPLE_API.read_text(encoding="utf-8"))
        spec["schema_version"] = "0.2"
        pretty_4 = (json.dumps(spec, indent=4, ensure_ascii=False) + "\r\n").encode("utf-8")
        compact_str = share.format_spec_json(spec)
        compact_bytes = compact_str.encode("utf-8")
        self.assertNotIn(b"\r\n", compact_bytes)
        self.assertTrue(compact_bytes.endswith(b"\n"))
        self.assertLess(len(compact_bytes), len(pretty_4))
        self.assertEqual(json.loads(compact_str), spec)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "spec.ghostspec.json"
            p.write_bytes(pretty_4)
            if os.name != "nt":
                os.chmod(p, 0o600)

            err = io.StringIO()
            with redirect_stderr(err):
                rc_chk1 = cli.main(["fmt", str(p), "--check"])
            self.assertEqual(rc_chk1, 1)

            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc_fmt = cli.main(["fmt", str(p), "-i"])
            self.assertEqual(rc_fmt, 0)
            self.assertEqual(p.read_bytes(), compact_bytes)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertEqual(cli.main(["fmt", str(p), "--check"]), 0)
            self.assertEqual(validator.validate_file_full(str(p))["status"], "PASS")

            # Subprocess stdout test verifies binary LF UTF-8 output (no CRLF translation)
            env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
            proc_out = subprocess.run(
                [sys.executable, "-m", "ghostspec.cli", "fmt", str(p)],
                env=env,
                capture_output=True,
                check=True,
            )
            self.assertEqual(proc_out.stdout, compact_bytes)
            self.assertNotIn(b"\r\n", proc_out.stdout)

            # --minify emits smaller valid JSON
            out_min = io.StringIO()
            with redirect_stdout(out_min):
                rc_min = cli.main(["fmt", str(p), "--minify"])
            self.assertEqual(rc_min, 0)
            self.assertLess(len(out_min.getvalue().encode("utf-8")), len(compact_bytes))

            # Reject combining -i and -o, duplicate keys, and lone surrogates
            with redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["fmt", str(p), "-i", "-o", str(Path(td) / "other.json")]), 1)
                dup = Path(td) / "dup.json"
                dup.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
                self.assertEqual(cli.main(["fmt", str(dup)]), 1)
                surr = Path(td) / "surr.json"
                surr.write_text('{"a": "\\uD800"}\n', encoding="utf-8")
                self.assertEqual(cli.main(["fmt", str(surr)]), 1)

    def test_v02_decimals_negatives_and_v01_strict_backwards_compatibility(self) -> None:
        """Issues #7 & #9: v0.2 accepts finite decimals + forbidden_key/forbidden_value; v0.1 stays strictly isolated."""
        base = json.loads(EXAMPLE_API.read_text(encoding="utf-8"))

        # v0.1 MUST still reject float in sequence Data, forbidden_key, forbidden_value, and data_model field values
        v01_flt = copy.deepcopy(base)
        v01_flt["acceptance_fixtures"][0]["steps"][0]["expect"].append({"at": ["body", "guestAvg"], "equals": 3.5})
        self.assertEqual(validator.validate_bytes_full(json.dumps(v01_flt).encode("utf-8"))["status"], "FAIL")

        v01_fk = copy.deepcopy(base)
        v01_fk["acceptance_fixtures"][0]["must_not_happen"].append(
            {"step": 1, "parent": ["body"], "forbidden_key": "rawToken"}
        )
        self.assertEqual(validator.validate_bytes_full(json.dumps(v01_fk).encode("utf-8"))["status"], "FAIL")

        v01_vals = copy.deepcopy(base)
        v01_vals["workflow"]["data_model"][0]["fields"].append({"name": "status", "type": "enum", "values": ["open"]})
        self.assertEqual(validator.validate_bytes_full(json.dumps(v01_vals).encode("utf-8"))["status"], "FAIL")

        # v0.2 accepts finite decimals, forbidden_key, forbidden_value, AND legacy absent_key/differs_from
        v02 = copy.deepcopy(base)
        v02["schema_version"] = "0.2"
        f1 = v02["acceptance_fixtures"][0]
        f1["steps"] = [f1["steps"][0]]
        f1["steps"][0]["input"] = {"title": "Score check", "weight": 0.5}
        f1["steps"][0]["expect"] = [
            {"at": ["status"], "equals": 201},
            {"at": ["body", "guestAvg"], "equals": 3.5},
            {"at": ["body", "totalVotes"], "equals": 4},
        ]
        f1["steps"][0]["bind"] = [{"as": "avg_val", "at": ["body", "guestAvg"]}]
        f1["must_not_happen"] = [
            {"step": 1, "parent": ["body"], "forbidden_key": "rawToken"},
            {"step": 1, "at": ["body", "guestAvg"], "forbidden_value": 0.0},
            {"step": 1, "parent": ["body"], "absent_key": "debugInfo"},
            {"step": 1, "at": ["body", "guestAvg"], "differs_from": -1.5},
        ]
        f1.pop("mocks", None)
        f3 = copy.deepcopy(v02["acceptance_fixtures"][2])
        f3.pop("applies_when", None)
        v02["acceptance_fixtures"] = [f1, f3]

        raw_v02 = json.dumps(v02, ensure_ascii=False).encode("utf-8")
        res_v02 = validator.validate_bytes_full(raw_v02)
        self.assertEqual(res_v02["status"], "PASS", res_v02["findings"])

        # Out-of-range float MUST FAIL even in v0.2
        v02_oor = copy.deepcopy(v02)
        v02_oor["acceptance_fixtures"][0]["steps"][0]["expect"][1]["equals"] = 1e20
        self.assertEqual(validator.validate_bytes_full(json.dumps(v02_oor).encode("utf-8"))["status"], "FAIL")

        # Markdown & HTML rendering handle forbidden_key and forbidden_value cleanly
        md_out = share.render_markdown(v02)
        self.assertIn("rawToken", md_out)
        self.assertIn("0.0", md_out)
        html_out = share.render_static_html(v02, "a" * 64, "demo.ghostspec.json")
        self.assertIn("rawToken", html_out)
        self.assertIn("65,536 bytes (64 KiB) raw limit", html_out)

        # Verify v0.2 trace: 3.5 == 3.5 and 4 == 4.0 (cross-language JS/Go/Python numeric equivalence), bool!=int
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "v02.ghostspec.json"
            sp.write_bytes(raw_v02)
            tr = Path(td) / "trace.json"
            trace_ok = {
                "trace_version": "0.2",
                "spec_id": v02["id"],
                "adapter": "v02-decimal-test/1.0",
                "cases": {
                    f1["id"]: {
                        "steps": [
                            {
                                "op": f1["steps"][0]["op"],
                                "input": {"title": "Score check", "weight": 0.5},
                                "response": {"status": 201, "body": {"guestAvg": 3.5, "totalVotes": 4.0}},
                            }
                        ]
                    },
                    f3["id"]: {"actual_output": f3["expected_output"]},
                },
            }
            tr.write_text(json.dumps(trace_ok), encoding="utf-8")
            receipt = verify.verify_trace_file(str(sp), str(tr))
            self.assertEqual(receipt["status"], "PASS", receipt)
            self.assertEqual(receipt["results"][0]["negatives_checked"], 4)

            # forbidden_key present MUST FAIL
            bad_fk = copy.deepcopy(trace_ok)
            bad_fk["cases"][f1["id"]]["steps"][0]["response"]["body"]["rawToken"] = "oops"
            tr.write_text(json.dumps(bad_fk), encoding="utf-8")
            self.assertEqual(verify.verify_trace_file(str(sp), str(tr))["status"], "FAIL")

            # forbidden_value matched (-0.0 == 0.0) MUST FAIL
            bad_fv = copy.deepcopy(trace_ok)
            bad_fv["cases"][f1["id"]]["steps"][0]["response"]["body"]["guestAvg"] = -0.0
            tr.write_text(json.dumps(bad_fv), encoding="utf-8")
            self.assertEqual(verify.verify_trace_file(str(sp), str(tr))["status"], "FAIL")

            # Bool/int coercion MUST STILL FAIL even with numeric_equiv=True
            self.assertFalse(verify._strict_equal(True, 1, numeric_equiv=True))
            self.assertFalse(verify._strict_equal(False, 0.0, numeric_equiv=True))
            self.assertTrue(verify._strict_equal(3, 3.0, numeric_equiv=True))
            self.assertFalse(verify._strict_equal(3, 3.0, numeric_equiv=False))

    def test_v02_data_model_field_optional_enum_values_and_rendering(self) -> None:
        """Issue #12: optional `values` enum array on v0.2 workflow.data_model[].fields[] + Markdown/HTML rendering."""
        spec = json.loads(EXAMPLE_API.read_text(encoding="utf-8"))
        spec["schema_version"] = "0.2"
        statuses = [
            "needs-candidates",
            "voting-open",
            "guest-confirmed",
            "recording-scheduled",
            "recorded",
            "aired",
        ]
        spec["workflow"]["data_model"][0]["fields"].append(
            {"name": "pipeline_status", "type": "enum", "values": statuses}
        )
        res = validator.validate_bytes_full(json.dumps(spec).encode("utf-8"))
        self.assertEqual(res["status"], "PASS", res["findings"])

        md = share.render_markdown(spec)
        self.assertIn("Data Model Enums", md)
        self.assertIn("needs-candidates", md)
        html_out = share.render_static_html(spec, "b" * 64, "demo.ghostspec.json")
        self.assertIn("Data Model Enums", html_out)
        self.assertIn("recording-scheduled", html_out)

        # Invalid values shapes rejected
        for bad_values in ([], [f"v{i}" for i in range(26)], ["x" * 61], [123]):
            bad = copy.deepcopy(spec)
            bad["workflow"]["data_model"][0]["fields"][-1]["values"] = bad_values
            self.assertEqual(validator.validate_bytes_full(json.dumps(bad).encode("utf-8"))["status"], "FAIL")

    def test_windows_path_and_git_security_guards_portable(self) -> None:
        """Issues #2 & #3: Windows path guards + trusted git.exe lookup reject repo/CWD-planted binaries."""
        for bad in (
            r"\\server\share\out.json",
            r"\\?\C:\out.json",
            r"\\.\NUL",
            "CON",
            "CONIN$",
            "CONOUT$",
            "nul.ghostspec.json",
            "COM1",
            "LPT9.json",
            "trailing.",
            "trailing ",
            "sub/../escape.json",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                _fs.prepare_windows_parent_dir(Path(bad))

        class _FakeStat:
            st_mode = stat.S_IFDIR | 0o755
            st_file_attributes = _fs._WIN_REPARSE_ATTR

        self.assertTrue(_fs.is_windows_reparse_or_symlink(_FakeStat()))  # type: ignore[arg-type]

        # Repo-planted git.exe inside repo_root MUST NOT be selected by _find_trusted_windows_git
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "untrusted-repo"
            repo.mkdir()
            (repo / "git.exe").write_bytes(b"fake")
            (repo / "git.bat").write_text("@echo pwned\r\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"PATH": f".{os.pathsep}{repo}"}):
                self.assertIsNone(scrubber._find_trusted_windows_git(repo))

    @unittest.skipUnless(os.name == "nt", "Native Windows end-to-end tests")
    def test_native_windows_end_to_end_commands(self) -> None:
        """Issues #1-#3, #6, #11: native Windows end-to-end coverage for all non-sandbox commands."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. render -o and compile-brief -o
            md_out = root / "nested" / "spec.md"
            self.assertEqual(cli.main(["render", str(EXAMPLE_MT940), "-o", str(md_out)]), 0)
            self.assertTrue(md_out.is_file())

            brief_out = root / "nested" / "brief.json"
            self.assertEqual(cli.main(["compile-brief", str(EXAMPLE_MT940), "-o", str(brief_out)]), 0)
            self.assertTrue(brief_out.is_file())

            # 2. fmt -o, stdout binary LF, and --check
            fmt_out = root / "formatted.ghostspec.json"
            self.assertEqual(cli.main(["fmt", str(EXAMPLE_MT940), "-o", str(fmt_out)]), 0)
            self.assertNotIn(b"\r\n", fmt_out.read_bytes())
            self.assertEqual(cli.main(["fmt", str(fmt_out), "--check"]), 0)
            self.assertEqual(cli.main(["validate", str(fmt_out)]), 0)
            self.assertEqual(cli.main(["scrub", str(fmt_out)]), 0)

            # 3. publish-static (new dir succeeds; non-empty --force refuses without deleting)
            pub_dir = root / "dist-share"
            self.assertEqual(cli.main(["publish-static", str(EXAMPLE_MT940), "--out", str(pub_dir)]), 0)
            self.assertTrue((pub_dir / "index.html").is_file())
            self.assertTrue((pub_dir / "SHA256SUMS").is_file())
            err = io.StringIO()
            with redirect_stderr(err):
                rc_force = cli.main(["publish-static", str(EXAMPLE_MT940), "--out", str(pub_dir), "--force"])
            self.assertEqual(rc_force, 1)
            self.assertIn("Atomic directory replacement is unsupported on Windows", err.getvalue())
            self.assertTrue((pub_dir / "index.html").is_file())

            # Reserved-name spec ID (e.g. "nul") refused on Windows publish-static
            nul_spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
            nul_spec["id"] = "nul"
            with self.assertRaises(ValueError):
                share.publish_static_bundle(nul_spec, json.dumps(nul_spec).encode("utf-8"), root / "nul-out")

            # 4. verify (exercises read_bounded with nofollow=True and O_BINARY on Windows)
            spec_obj = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
            cases = {
                f["id"]: {"actual_output": f["expected_output"]}
                for f in spec_obj["acceptance_fixtures"]
                if "applies_when" not in f
            }
            trace_p = root / "trace.json"
            trace_p.write_text(
                json.dumps({"trace_version": "0.1", "spec_id": spec_obj["id"], "adapter": "win/1.0", "cases": cases}),
                encoding="utf-8",
            )
            self.assertEqual(cli.main(["verify", str(EXAMPLE_MT940), str(trace_p)]), 0)

            # 5. fetch_spec (initial write via os.link, no-force conflict, --force replace)
            payload = EXAMPLE_MT940.read_bytes()
            payload_sha = hashlib.sha256(payload).hexdigest()

            class _WinFakeResp:
                status = 200
                headers = {"Content-Length": str(len(payload))}

                def __init__(self) -> None:
                    self._buf = io.BytesIO(payload)

                def read1(self, n: int = -1) -> bytes:
                    return self._buf.read(n)

                def read(self, n: int = -1) -> bytes:
                    return self._buf.read(n)

                def __enter__(self) -> _WinFakeResp:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

            class _WinFakeOpener:
                def open(self, req: object, timeout: float = 15.0) -> _WinFakeResp:
                    return _WinFakeResp()

            fetched_p = root / "fetched" / "amex.ghostspec.json"
            info = fetch.fetch_spec(
                "https://ghostspec.ai/specs/amex.ghostspec.json",
                payload_sha,
                fetched_p,
                opener=_WinFakeOpener(),
            )
            self.assertEqual(info["sha256"], payload_sha)
            self.assertEqual(fetched_p.read_bytes(), payload)
            with self.assertRaises(ValueError):
                fetch.fetch_spec(
                    "https://ghostspec.ai/specs/amex.ghostspec.json",
                    payload_sha,
                    fetched_p,
                    force=False,
                    opener=_WinFakeOpener(),
                )
            fetch.fetch_spec(
                "https://ghostspec.ai/specs/amex.ghostspec.json",
                payload_sha,
                fetched_p,
                force=True,
                opener=_WinFakeOpener(),
            )

            # 6. extract-signals (counts-only AND --include-excerpts + real git log on Windows)
            repo = root / "demo-repo"
            (repo / "src").mkdir(parents=True)
            (repo / ".claude" / "rules").mkdir(parents=True)
            (repo / "README.md").write_text("# Demo Tool\nHandles retries cleanly.\n", encoding="utf-8")
            (repo / "pyproject.toml").write_text('[project]\nname="demo"\ndependencies=["httpx>=0.27"]\n', encoding="utf-8")
            (repo / "src" / "app.py").write_text("# GOTCHA: Retry on 429 with jitter\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET_KEY=should_never_be_read\n", encoding="utf-8")
            (repo / ".claude" / "rules" / "style.md").write_text("Keep responses concise.\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "add", "README.md", "pyproject.toml", "src/app.py", ".claude/rules/style.md"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "fix: retry 429 rate limit with backoff"], cwd=str(repo), check=True)

            counts = scrubber.extract_signals(repo, counts_only=True)
            self.assertEqual(counts["mode"], "counts_only")
            self.assertEqual(counts["counts"]["content_reads_performed"], 0)
            self.assertEqual(counts["counts"]["agent_docs"], 2)
            self.assertEqual(counts["counts"]["dependency_manifests"], 1)
            self.assertGreaterEqual(counts["counts"]["skipped_sensitive_or_ignored_count"], 1)

            excerpts = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertEqual(excerpts["mode"], "local_excerpts")
            self.assertIn("README.md", excerpts["agent_docs"])
            self.assertIn(".claude/rules/style.md", excerpts["agent_docs"])
            self.assertEqual(excerpts["dependency_names"].get("pyproject.toml"), ["httpx"])
            self.assertTrue(any(a["file"] == "src/app.py" for a in excerpts["code_annotations"]))
            self.assertTrue(any("429" in c["subject"] for c in excerpts["git_gotcha_commits"]))
            self.assertFalse(excerpts["totals"]["git_collection_incomplete"])

            # 7. run-sandboxed fails cleanly with exit 2 and WSL 2 guidance
            err_sb = io.StringIO()
            with redirect_stderr(err_sb):
                rc_sb = cli.main(["run-sandboxed", str(EXAMPLE_MT940), "--dry-run-grants"])
            self.assertEqual(rc_sb, 2)
            self.assertIn("OS sandboxing is not supported natively on Windows", err_sb.getvalue())


if __name__ == "__main__":
    unittest.main()
