"""Comprehensive Ghostspec v0.1 tests: schema, capabilities, ecosystems, verify grader, and Seatbelt."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ghostspec import validator  # noqa: E402
from ghostspec.sandbox import compile_behavioral_brief  # noqa: E402
from ghostspec.scrubber import scrub_file  # noqa: E402
from ghostspec.verify import verify_trace_file  # noqa: E402

EXAMPLE_V01 = ROOT / "examples" / "stateful-review-api.ghostspec.json"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run([sys.executable, "-m", "ghostspec.cli", *args], capture_output=True, text=True, env=env)


def load_v01() -> dict:
    return json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))


class TestGhostspecV01(unittest.TestCase):
    def _val(self, spec: dict) -> dict:
        with tempfile.NamedTemporaryFile("w", suffix=".ghostspec.json", delete=False, encoding="utf-8") as tf:
            json.dump(spec, tf)
            p = Path(tf.name)
        try:
            return validator.validate_file_full(str(p), online=False)
        finally:
            p.unlink(missing_ok=True)

    def test_v01_example_validates_scrubs_renders_and_publishes(self) -> None:
        res = validator.validate_file_full(str(EXAMPLE_V01), online=False)
        self.assertEqual(res["status"], "PASS", msg=res["findings"])
        scr = scrub_file(EXAMPLE_V01)
        self.assertEqual(scr["status"], "CLEAN", msg=scr["findings"])
        self.assertEqual(scr["privacy_audit_card"]["manifest_local_services"], ["local_llm (http)"])

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "dist"
            pub = run_cli("publish-static", str(EXAMPLE_V01), "--out", str(out_dir))
            self.assertEqual(pub.returncode, 0, msg=pub.stderr)
            md = (out_dir / "stateful-review-api.md").read_text(encoding="utf-8")
            self.assertIn("Local Services (Loopback Only)", md)
            self.assertIn("Conditional Interface", md)
            self.assertIn("create_document", md)
            self.assertIn("must not contain key", md)
            sums = (out_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(sums), 3)
            for ln in sums:
                dig, fname = ln.split("  ", 1)
                self.assertEqual(dig, hashlib.sha256((out_dir / fname).read_bytes()).hexdigest())

    def test_version_dispatch_and_capability_constraints(self) -> None:
        # Unsupported schema versions rejected
        for bad_ver in ("0.3", "0.4"):
            s_bad_v = load_v01()
            s_bad_v["schema_version"] = bad_ver
            self.assertEqual(self._val(s_bad_v)["status"], "FAIL")

        # loopback_only requires local_services and forbids external_domains
        s_no_svc = load_v01()
        del s_no_svc["manifest"]["local_services"]
        self.assertEqual(self._val(s_no_svc)["status"], "FAIL")

        s_ext_conflict = load_v01()
        s_ext_conflict["manifest"]["external_domains"].append({
            "domain": "api.openai.com", "purpose": "Conflict test", "required": True, "auth_type": "bearer",
        })
        self.assertEqual(self._val(s_ext_conflict)["status"], "FAIL")

        # local_services forbidden when network == 'none'
        s_none_svc = load_v01()
        s_none_svc["manifest"]["app_runtime_requirements"]["network"] = "none"
        self.assertEqual(self._val(s_none_svc)["status"], "FAIL")

    def test_conditional_interface_and_applies_when_compile_and_reject_invalid_branches(self) -> None:
        spec = load_v01()
        # Compile with cli_tool -> resolves ui_or_interface.kind=='cli' and skips F-3
        b_cli = compile_behavioral_brief(spec, {"client_surface": "cli_tool"})
        self.assertEqual(b_cli["workflow"]["ui_or_interface"]["kind"], "cli")
        self.assertEqual([f["id"] for f in b_cli["acceptance_fixtures"]], ["F-1", "F-2"])
        self.assertEqual(len(b_cli["skipped_fixtures"]), 1)
        self.assertEqual(b_cli["skipped_fixtures"][0]["id"], "F-3")

        # Compile with default http_api -> resolves kind=='api' and keeps F-1..F-3
        b_api = compile_behavioral_brief(spec, {})
        self.assertEqual(b_api["workflow"]["ui_or_interface"]["kind"], "api")
        self.assertEqual([f["id"] for f in b_api["acceptance_fixtures"]], ["F-1", "F-2", "F-3"])
        self.assertEqual(b_api["skipped_fixtures"], [])

        # Reject allow_custom=True on conditional slot
        s_cust = load_v01()
        s_cust["adaptation_slots"][0]["allow_custom"] = True
        self.assertEqual(self._val(s_cust)["status"], "FAIL")

        # Reject invalid/typo inactive variant branch
        s_typo = load_v01()
        s_typo["workflow"]["ui_or_interface"]["variants"][1]["interface"]["kind"] = "bogus_kind"
        self.assertEqual(self._val(s_typo)["status"], "FAIL")

        # Reject < 2 unconditional fixtures
        s_uncond = load_v01()
        s_uncond["acceptance_fixtures"][0]["applies_when"] = {"slot": "client_surface", "equals": "http_api"}
        self.assertEqual(self._val(s_uncond)["status"], "FAIL")

    def test_sequence_static_validation_rejects_forward_refs_duplicates_and_13th_step(self) -> None:
        # Forward reference
        s_fwd = load_v01()
        s_fwd["acceptance_fixtures"][1]["steps"][0]["inject"] = [{"key": "x", "from": "session"}]
        self.assertEqual(self._val(s_fwd)["status"], "FAIL")

        # Duplicate bind name
        s_dup = load_v01()
        s_dup["acceptance_fixtures"][1]["steps"][2]["bind"] = [{"as": "doc", "at": ["body", "id"]}]
        self.assertEqual(self._val(s_dup)["status"], "FAIL")

        # 13th step exceeds max 12
        s_13 = load_v01()
        s_13["acceptance_fixtures"][0]["steps"] = [
            {"op": "ping", "input": {}, "expect": [{"at": ["status"], "equals": 200}]} for _ in range(13)
        ]
        self.assertEqual(self._val(s_13)["status"], "FAIL")

    def test_expanded_ecosystems_patterns_and_separated_online_evidence(self) -> None:
        spec = load_v01()
        spec["manifest"]["reference_packages"] = [
            {"ecosystem": "spm", "name": "gonzalezreal/swift-markdown-ui", "capability_role": "Markdown renderer", "required": False},
            {"ecosystem": "homebrew", "name": "fswatch", "capability_role": "File watcher", "required": False},
            {"ecosystem": "maven", "name": "org.apache.commons:commons-lang3", "capability_role": "String utils", "required": False},
            {"ecosystem": "nuget", "name": "newtonsoft.json", "capability_role": "JSON parser", "required": False},
            {"ecosystem": "composer", "name": "guzzlehttp/guzzle", "capability_role": "HTTP client", "required": False},
            {"ecosystem": "rubygems", "name": "rack", "capability_role": "Web interface", "required": False},
            {"ecosystem": "system_cli", "name": "sqlite3", "capability_role": "SQLite CLI", "required": False},
        ]
        spec["gotchas"][0]["manifest_refs"].extend(["maven:org.apache.commons:commons-lang3", "spm:gonzalezreal/swift-markdown-ui"])
        self.assertEqual(self._val(spec)["status"], "PASS")

        # Reject .git suffix on spm and uppercase nuget and duplicate canonical PyPI
        s_bad_spm = copy.deepcopy(spec)
        s_bad_spm["manifest"]["reference_packages"][0]["name"] = "gonzalezreal/swift-markdown-ui.git"
        self.assertEqual(self._val(s_bad_spm)["status"], "FAIL")

        s_dup_pypi = load_v01()
        s_dup_pypi["manifest"]["reference_packages"] = [
            {"ecosystem": "pypi", "name": "pydantic-settings", "capability_role": "Settings loader", "required": True},
            {"ecosystem": "pypi", "name": "Pydantic_Settings", "capability_role": "Duplicate PEP 503 canonical name", "required": False},
        ]
        self.assertEqual(self._val(s_dup_pypi)["status"], "FAIL")

        # Stub http_json and verify separated identity/advisory/policy & zero requests for HOST_CLI
        called_urls: list[str] = []

        def fake_http(url: str, data=None, timeout=8.0):
            called_urls.append(url)
            if "api.osv.dev" in url:
                return 200, {"vulns": []}
            if "api.github.com/repos/gonzalezreal/swift-markdown-ui" in url:
                return 200, {"full_name": "gonzalezreal/swift-markdown-ui", "private": False, "created_at": "2020-01-01T00:00:00Z"}
            if "formulae.brew.sh" in url:
                return 200, {"name": "fswatch"}
            if "api.deps.dev" in url:
                return 200, {"packageKey": {"system": "MAVEN", "name": "org.apache.commons:commons-lang3"}}
            if "api.nuget.org" in url:
                return 200, {"count": 1, "items": [{"@id": "https://api.nuget.org/v3/registration5-semver1/newtonsoft.json/page/0.0.1/13.0.1.json"}]}
            if "repo.packagist.org" in url:
                return 200, {"packages": {"guzzlehttp/guzzle": [{"version": "7.9.0"}]}}
            if "rubygems.org" in url:
                return 200, {"name": "rack"}
            return 404, None

        with mock.patch.object(validator, "http_json", side_effect=fake_http):
            reps, _ = validator.verify_packages_online(spec)
        by_eco = {r["ecosystem"]: r for r in reps}
        self.assertEqual(by_eco["spm"]["identity_status"], "SOURCE_REPO")
        self.assertEqual(by_eco["homebrew"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["maven"]["identity_status"], "INDEXED")
        self.assertEqual(by_eco["nuget"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["composer"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["rubygems"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["system_cli"]["identity_status"], "HOST_CLI")
        self.assertEqual(by_eco["system_cli"]["advisory_status"], "INAPPLICABLE")
        self.assertFalse(any("sqlite3" in u for u in called_urls))

    def test_verify_offline_trace_grader_sequence_and_adversarial_failures(self) -> None:
        def make_trace(doc_id: str, sess_id: str, copy_id: str, *, include_f3: bool = True) -> dict:
            t: dict = {
                "trace_version": "0.1",
                "spec_id": "stateful-review-api",
                "adapter": "unit-test-adapter",
                "cases": {
                    "F-1": {
                        "steps": [
                            {"op": "get_inbox", "input": {"authenticated": False}, "response": {"status": 401, "body": {"error": "unauthorized"}}}
                        ],
                        "observed_calls": {"service:local_llm": 0},
                    },
                    "F-2": {
                        "steps": [
                            {"op": "create_document", "input": {"markdown": "First draft"}, "response": {"status": 201, "body": {"id": doc_id, "content_hash": "h_abc123"}}},
                            {"op": "start_session", "input": {"document_id": doc_id, "content_hash": "h_abc123"}, "response": {"status": 201, "body": {"id": sess_id}}},
                            {"op": "update_document", "input": {"document_id": doc_id, "markdown": "Second draft"}, "response": {"status": 200, "body": {"id": doc_id}}},
                            {"op": "finalize", "input": {"session_id": sess_id}, "response": {"status": 200, "body": {"conflict_copy_document_id": copy_id}}},
                            {"op": "read_document", "input": {"document_id": copy_id}, "response": {"status": 200, "body": {"id": copy_id, "current_markdown": "Second draft", "source": "conflict-copy"}}},
                            {"op": "read_document", "input": {"document_id": doc_id}, "response": {"status": 200, "body": {"id": doc_id, "current_markdown": "Second draft", "source": "author"}}},
                        ],
                        "observed_calls": {"service:local_llm": 1},
                    },
                },
            }
            if include_f3:
                t["cases"]["F-3"] = {"actual_output": {"status": 200, "body": {"ok": True, "version": "1.0"}}}
            return t

        def grade(trace_obj: dict, answers: dict | None = None) -> dict:
            with tempfile.NamedTemporaryFile("w", suffix=".trace.json", delete=False, encoding="utf-8") as tf:
                json.dump(trace_obj, tf)
                p = Path(tf.name)
            try:
                return verify_trace_file(str(EXAMPLE_V01), str(p), answers=answers)
            finally:
                p.unlink(missing_ok=True)

        # 1. Two completely different random ID seeds both PASS
        r1 = grade(make_trace("doc_alpha", "sess_101", "copy_999"))
        self.assertEqual(r1["status"], "PASS", msg=r1)
        self.assertEqual(r1["passed_count"], 3)
        r2 = grade(make_trace("d-777", "s-888", "c-444"))
        self.assertEqual(r2["status"], "PASS", msg=r2)

        # 2. Choosing cli_tool skips F-3 cleanly (2/2 active pass, 1 skipped)
        r_cli = grade(make_trace("d1", "s1", "c1", include_f3=False), answers={"client_surface": "cli_tool"})
        self.assertEqual(r_cli["status"], "PASS", msg=r_cli)
        self.assertEqual(r_cli["passed_count"], 2)
        self.assertEqual(r_cli["active_count"], 2)
        self.assertEqual(len(r_cli["skipped_by_choice"]), 1)

        # 3. Wrong injected ID (adapter dropped capture binding!) MUST FAIL
        t_wrong_inj = make_trace("d1", "s1", "c1")
        t_wrong_inj["cases"]["F-2"]["steps"][4]["input"]["document_id"] = "wrong_copy_id"
        self.assertEqual(grade(t_wrong_inj)["status"], "FAIL")

        # 4. absent_key when key is null (null IS present!) MUST FAIL
        t_null_key = make_trace("d1", "s1", "c1")
        t_null_key["cases"]["F-1"]["steps"][0]["response"]["body"]["items"] = None
        self.assertEqual(grade(t_null_key)["status"], "FAIL")

        # 5. Missing observed_calls observer MUST FAIL
        t_no_obs = make_trace("d1", "s1", "c1")
        del t_no_obs["cases"]["F-1"]["observed_calls"]
        self.assertEqual(grade(t_no_obs)["status"], "FAIL")

        # 6. Non-zero observed_calls MUST FAIL
        t_called = make_trace("d1", "s1", "c1")
        t_called["cases"]["F-1"]["observed_calls"]["service:local_llm"] = 1
        self.assertEqual(grade(t_called)["status"], "FAIL")

        # 7. Missing path on differs_from MUST FAIL
        t_miss_diff = make_trace("d1", "s1", "c1")
        del t_miss_diff["cases"]["F-2"]["steps"][5]["response"]["body"]["source"]
        self.assertEqual(grade(t_miss_diff)["status"], "FAIL")

        # 8. Bool/int coercion (True vs 1) AND int/float coercion (200 vs 200.0) MUST FAIL
        t_bool = make_trace("d1", "s1", "c1")
        t_bool["cases"]["F-3"]["actual_output"]["body"]["ok"] = 1
        self.assertEqual(grade(t_bool)["status"], "FAIL")

        t_flt = make_trace("d1", "s1", "c1")
        t_flt["cases"]["F-3"]["actual_output"]["status"] = 200.0
        self.assertEqual(grade(t_flt)["status"], "FAIL")

        # 9. Oversized response envelope (>128 array items) MUST FAIL
        t_big = make_trace("d1", "s1", "c1")
        t_big["cases"]["F-1"]["steps"][0]["response"]["extra"] = list(range(129))
        self.assertEqual(grade(t_big)["status"], "FAIL")

        # 10. Unused / missing mock consumption counter on F-2 MUST FAIL
        t_nomock = make_trace("d1", "s1", "c1")
        del t_nomock["cases"]["F-2"]["observed_calls"]
        self.assertEqual(grade(t_nomock)["status"], "FAIL")

        # 11. Malformed trace_version=[] and legacy "0.2" return structured FAIL receipt (no TypeError) & no raw payload echo
        t_v02 = make_trace("d1", "s1", "c1")
        t_v02["trace_version"] = "0.2"
        self.assertEqual(grade(t_v02)["status"], "FAIL")

        t_bad = {"trace_version": [], "spec_id": "SECRET_SENTINEL_123"}
        r_bad = grade(t_bad)
        self.assertEqual(r_bad["status"], "FAIL")
        self.assertNotIn("SECRET_SENTINEL_123", json.dumps(r_bad))

        t_leak = make_trace("d1", "s1", "c1")
        t_leak["cases"]["F-1"]["observed_calls"]["service:local_llm"] = "SECRET_BODY_LEAK"
        r_leak = grade(t_leak)
        self.assertEqual(r_leak["status"], "FAIL")
        self.assertNotIn("SECRET_BODY_LEAK", json.dumps(r_leak))

    def test_v01_openai_review_hardening_checks(self) -> None:
        from ghostspec.scrubber import extract_signals
        from ghostspec.share import render_markdown

        # 1. Positional 4th arg counts_only=True stays counts_only (zero content reads!)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "priv"
            (repo / "secrets").mkdir(parents=True)
            (repo / "secrets" / "README.md").write_text("TOP SECRET", encoding="utf-8")
            (repo / "README.md").write_text("Hello", encoding="utf-8")
            c = extract_signals(repo, 60, None, True)
            self.assertEqual(c["mode"], "counts_only")
            self.assertEqual(c["counts"]["agent_docs"], 1)
            self.assertEqual(c["counts"]["content_reads_performed"], 0)

        # 2. OSV next_page_token + mismatched npm name + deps.dev 404 => INCOMPLETE (never ALLOW_NAME_ONLY / never BLOCKED)
        s = load_v01()
        s["manifest"]["reference_packages"] = [
            {"ecosystem": "npm", "name": "lodash", "capability_role": "Utility lib", "required": True},
            {"ecosystem": "maven", "name": "org.example:demo", "capability_role": "Maven lib", "required": False},
        ]
        def stub_incomplete(url: str, data=None, timeout=8.0):
            if "osv.dev" in url:
                return 200, {"vulns": [], "next_page_token": "more"}
            if "registry.npmjs.org" in url:
                return 200, {"name": "other-pkg", "time": {"created": "2015-01-01T00:00:00Z"}}
            return 404, None

        with mock.patch.object(validator, "http_json", side_effect=stub_incomplete):
            reps, _ = validator.verify_packages_online(s)
        self.assertEqual(reps[0]["policy_result"], "INCOMPLETE")
        self.assertEqual(reps[1]["policy_result"], "INCOMPLETE")
        self.assertNotEqual(reps[1]["tier"], "BLOCKED")

        # 3. Unicode Kelvin sign rejected in npm package name
        s_kelv = load_v01()
        s_kelv["manifest"]["reference_packages"] = [
            {"ecosystem": "npm", "name": "pac\u212aage", "capability_role": "Bad unicode", "required": False},
        ]
        self.assertEqual(self._val(s_kelv)["status"], "FAIL")

        # 4. Backtick in applies_when option fenced safely in render_markdown (CommonMark multi-backtick)
        s_bt = load_v01()
        s_bt["adaptation_slots"][0]["options"] = ["http_api", "cli`tool"]
        s_bt["workflow"]["ui_or_interface"]["variants"][1]["option"] = "cli`tool"
        s_bt["acceptance_fixtures"][2]["applies_when"]["equals"] = "cli`tool"
        md = render_markdown(s_bt)
        self.assertNotIn("when `client_surface==cli`tool`)", md)
        self.assertIn("when ``client_surface==cli`tool``)", md)

    @unittest.skipUnless(platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists(), "macOS Seatbelt only")
    def test_live_seatbelt_emit_trace_and_verify_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "emit_trace.py"
            script.write_text(
                "import json, pathlib\n"
                "brief = json.loads(pathlib.Path('behavioral_brief.json').read_text())\n"
                "assert brief['workflow']['ui_or_interface']['kind'] == 'cli'\n"
                "trace = {\n"
                "  'trace_version': '0.1', 'spec_id': brief['spec_id'], 'adapter': 'seatbelt-live',\n"
                "  'cases': {\n"
                "    'F-1': {'steps': [{'op': 'get_inbox', 'input': {'authenticated': False}, 'response': {'status': 401, 'body': {'error': 'no'}}}], 'observed_calls': {'service:local_llm': 0}},\n"
                "    'F-2': {'steps': [\n"
                "      {'op': 'create_document', 'input': {'markdown': 'First draft'}, 'response': {'status': 201, 'body': {'id': 'd9', 'content_hash': 'h9'}}},\n"
                "      {'op': 'start_session', 'input': {'document_id': 'd9', 'content_hash': 'h9'}, 'response': {'status': 201, 'body': {'id': 's9'}}},\n"
                "      {'op': 'update_document', 'input': {'document_id': 'd9', 'markdown': 'Second draft'}, 'response': {'status': 200, 'body': {'id': 'd9'}}},\n"
                "      {'op': 'finalize', 'input': {'session_id': 's9'}, 'response': {'status': 200, 'body': {'conflict_copy_document_id': 'c9'}}},\n"
                "      {'op': 'read_document', 'input': {'document_id': 'c9'}, 'response': {'status': 200, 'body': {'id': 'c9', 'current_markdown': 'Second draft', 'source': 'conflict-copy'}}},\n"
                "      {'op': 'read_document', 'input': {'document_id': 'd9'}, 'response': {'status': 200, 'body': {'id': 'd9', 'current_markdown': 'Second draft', 'source': 'author'}}},\n"
                "    ], 'observed_calls': {'service:local_llm': 1}},\n"
                "  },\n"
                "}\n"
                "pathlib.Path('trace.json').write_text(json.dumps(trace))\n",
                encoding="utf-8",
            )
            res = run_cli(
                "run-sandboxed", str(EXAMPLE_V01),
                "--answers", '{"client_surface": "cli_tool"}',
                "--stage", f"{script}:emit_trace.py",
                "--keep-dir",
                "--", sys.executable, "emit_trace.py",
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
            kept_line = [ln for ln in res.stderr.splitlines() if "Kept sandbox dir:" in ln][0]
            kept_dir = Path(kept_line.split("Kept sandbox dir:", 1)[1].strip())
            kept_ws_lines = [ln for ln in res.stderr.splitlines() if "Kept workspace dir:" in ln]
            self.assertEqual(len(kept_ws_lines), 1, msg=res.stderr)
            kept_ws = Path(kept_ws_lines[0].split("Kept workspace dir:", 1)[1].strip())
            self.assertEqual(kept_ws, kept_dir / "workspace")
            try:
                ver = run_cli(
                    "verify", str(EXAMPLE_V01), str(kept_ws / "trace.json"),
                    "--answers", '{"client_surface": "cli_tool"}',
                    "--json",
                )
                self.assertEqual(ver.returncode, 0, msg=ver.stdout + ver.stderr)
                receipt = json.loads(ver.stdout)
                self.assertEqual(receipt["status"], "PASS")
                self.assertEqual(receipt["passed_count"], 2)
                self.assertEqual(receipt["skipped_by_choice"][0]["id"], "F-3")
            finally:
                import shutil
                shutil.rmtree(kept_dir, ignore_errors=True)

            # Verify --stage rejects .env and hard links, and --timeout returns 124
            bad_env = Path(td) / "envdir"
            bad_env.mkdir()
            (bad_env / ".env").write_text("SECRET=1\n", encoding="utf-8")
            self.assertNotEqual(run_cli("run-sandboxed", str(EXAMPLE_V01), "--stage", str(bad_env), "--dry-run-grants").returncode, 0)

            hl_dir = Path(td) / "hldir"
            hl_dir.mkdir()
            orig_f = Path(td) / "outside.txt"
            orig_f.write_text("x", encoding="utf-8")
            os.link(orig_f, hl_dir / "linked.txt")
            self.assertNotEqual(run_cli("run-sandboxed", str(EXAMPLE_V01), "--stage", str(hl_dir), "--dry-run-grants").returncode, 0)

            res_to = run_cli(
                "run-sandboxed", str(EXAMPLE_V01), "--timeout", "0.5",
                "--", sys.executable, "-c", "import time; time.sleep(5)",
            )
            self.assertEqual(res_to.returncode, 124)

    @unittest.skipIf(os.name == "nt", "POSIX sandbox keep-dir path printing")
    def test_keep_dir_prints_sandbox_and_workspace_paths(self) -> None:
        import contextlib
        import io
        import shutil
        from ghostspec import sandbox

        spec = load_v01()
        stderr_buf = io.StringIO()
        kept_root: Path | None = None
        try:
            with (
                mock.patch.object(sandbox, "_resolve_sandbox_backend", return_value=("macos_seatbelt", None)),
                mock.patch.object(sandbox, "_run_supervised_process", return_value=0),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc = sandbox.run_sandboxed(spec, ["/usr/bin/true"], keep_dir=True)
            self.assertEqual(rc, 0)
            lines = stderr_buf.getvalue().splitlines()
            sandbox_lines = [ln for ln in lines if ln.startswith("[ghostspec] Kept sandbox dir: ")]
            workspace_lines = [ln for ln in lines if ln.startswith("[ghostspec] Kept workspace dir: ")]
            self.assertEqual(len(sandbox_lines), 1, msg=stderr_buf.getvalue())
            self.assertEqual(len(workspace_lines), 1, msg=stderr_buf.getvalue())
            kept_root = Path(sandbox_lines[0].split("Kept sandbox dir: ", 1)[1])
            kept_workspace = Path(workspace_lines[0].split("Kept workspace dir: ", 1)[1])
            self.assertEqual(kept_workspace, kept_root / "workspace")
            self.assertTrue(kept_workspace.is_dir())
        finally:
            if kept_root is not None:
                shutil.rmtree(kept_root, ignore_errors=True)

    def test_verify_cli_error_receipts_match_error_verify_output_contract(self) -> None:
        import re

        sha_re = re.compile(r"^[0-9a-f]{64}$")
        spec_id_re = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$")
        required_keys = {
            "status",
            "error",
            "spec_sha256",
            "trace_sha256",
            "active_count",
            "passed_count",
            "failed_count",
            "skipped_by_choice",
            "results",
        }
        allowed_keys = required_keys | {"spec_id", "schema_version"}

        def assert_error_verify_output(payload: dict) -> None:
            self.assertIsInstance(payload, dict)
            self.assertTrue(required_keys.issubset(payload.keys()), msg=f"Missing required keys: {required_keys - set(payload)}")
            self.assertTrue(set(payload.keys()).issubset(allowed_keys), msg=f"Unexpected extra keys: {set(payload) - allowed_keys}")
            self.assertEqual(payload["status"], "FAIL")
            self.assertIsInstance(payload["error"], str)
            self.assertGreaterEqual(len(payload["error"]), 1)
            for sha_key in ("spec_sha256", "trace_sha256"):
                val = payload[sha_key]
                self.assertTrue(
                    val is None or val == "UNHASHED_OVERSIZED" or (isinstance(val, str) and sha_re.fullmatch(val) is not None),
                    msg=f"Invalid {sha_key}: {val!r}",
                )
            for count_key in ("active_count", "passed_count", "failed_count"):
                self.assertIs(type(payload[count_key]), int)
                self.assertGreaterEqual(payload[count_key], 0)
            self.assertEqual(payload["passed_count"], 0)
            self.assertIsInstance(payload["skipped_by_choice"], list)
            for sk in payload["skipped_by_choice"]:
                self.assertEqual(set(sk.keys()), {"id", "reason"})
                self.assertIsInstance(sk["id"], str)
                self.assertIsInstance(sk["reason"], str)
                self.assertGreaterEqual(len(sk["id"]), 1)
                self.assertGreaterEqual(len(sk["reason"]), 1)
            self.assertEqual(payload["results"], [])
            if "spec_id" in payload:
                self.assertIsInstance(payload["spec_id"], str)
                self.assertIsNotNone(spec_id_re.fullmatch(payload["spec_id"]))
            if "schema_version" in payload:
                self.assertEqual(payload["schema_version"], "0.1")

        with tempfile.TemporaryDirectory() as td:
            oversized_spec = Path(td) / "big.ghostspec.json"
            oversized_spec.write_bytes(b" " * (validator.MAX_SPEC_BYTES + 10))
            dummy_trace = Path(td) / "trace.json"
            dummy_trace.write_text("{}", encoding="utf-8")

            cases = [
                ("bad_inline_answers", ("verify", str(EXAMPLE_V01), str(dummy_trace), "--answers", "{bad", "--json"), None, None),
                ("missing_answers_file", ("verify", str(EXAMPLE_V01), str(dummy_trace), "--answers", "/nonexistent/answers.json", "--json"), None, None),
                ("invalid_answer_choice", ("verify", str(EXAMPLE_V01), str(dummy_trace), "--answers", '{"client_surface": "bogus"}', "--json"), "hex", None),
                ("missing_spec", ("verify", "/nonexistent/spec.ghostspec.json", str(dummy_trace), "--json"), None, None),
                ("oversized_spec", ("verify", str(oversized_spec), str(dummy_trace), "--json"), "UNHASHED_OVERSIZED", None),
                ("missing_trace", ("verify", str(EXAMPLE_V01), "/nonexistent/trace.json", "--json"), "hex", None),
            ]
            for label, argv, exp_spec_sha, exp_trace_sha in cases:
                res = run_cli(*argv)
                self.assertEqual(res.returncode, 1, msg=f"{label}: {res.stdout} {res.stderr}")
                payload = json.loads(res.stdout)
                assert_error_verify_output(payload)
                if exp_spec_sha == "hex":
                    self.assertIsNotNone(sha_re.fullmatch(payload["spec_sha256"] or ""), msg=label)
                else:
                    self.assertEqual(payload["spec_sha256"], exp_spec_sha, msg=label)
                self.assertEqual(payload["trace_sha256"], exp_trace_sha, msg=label)
                if label == "invalid_answer_choice":
                    self.assertEqual(payload.get("spec_id"), "stateful-review-api")
                    self.assertEqual(payload.get("schema_version"), "0.1")

            # Non-JSON error UX on bad --answers still prints Error: to stderr and exits 1
            res_plain = run_cli("verify", str(EXAMPLE_V01), str(dummy_trace), "--answers", "{bad")
            self.assertEqual(res_plain.returncode, 1)
            self.assertIn("Error:", res_plain.stderr)
            self.assertEqual(res_plain.stdout, "")

    def test_share_intent_reminder_prints_to_stderr_without_polluting_json_stdout(self) -> None:
        expected = (
            "[ghostspec] Reminder: Only extract and share tools you created (or are authorized to share) "
            "and intend to make public. Review the generated .ghostspec.json before publishing."
        )
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "README.md").write_text("# Demo\n", encoding="utf-8")

            r_ext = run_cli("extract-signals", str(repo))
            self.assertEqual(r_ext.returncode, 0, msg=r_ext.stderr)
            self.assertIn(expected, r_ext.stderr)
            self.assertNotIn(expected, r_ext.stdout)
            self.assertEqual(json.loads(r_ext.stdout)["mode"], "counts_only")

            r_scr = run_cli("scrub", str(EXAMPLE_V01), "--json")
            self.assertEqual(r_scr.returncode, 0, msg=r_scr.stderr)
            self.assertIn(expected, r_scr.stderr)
            self.assertNotIn(expected, r_scr.stdout)
            self.assertEqual(json.loads(r_scr.stdout)["status"], "CLEAN")

            out_dir = Path(td) / "dist-share"
            r_pub = run_cli("publish-static", str(EXAMPLE_V01), "--out", str(out_dir))
            self.assertEqual(r_pub.returncode, 0, msg=r_pub.stderr)
            self.assertIn(expected, r_pub.stderr)
            self.assertNotIn(expected, r_pub.stdout)
            self.assertEqual(json.loads(r_pub.stdout)["files"][0], "stateful-review-api.ghostspec.json")

    def test_scrub_json_missing_client_terms_and_deep_answers_recursion_error(self) -> None:
        # 1. scrub --json with unreadable --client-terms-file emits valid JSON error on stdout
        r_scr = run_cli("scrub", str(EXAMPLE_V01), "--json", "--client-terms-file", "/nonexistent/terms.txt")
        self.assertEqual(r_scr.returncode, 1)
        payload = json.loads(r_scr.stdout)
        self.assertEqual(payload["status"], "FAIL")
        self.assertTrue(payload["error"])

        # 2. Deeply nested --answers JSON triggers RecursionError -> clean ErrorVerifyOutput (zero traceback)
        deep_answers = ("{\"a\":" * 1500) + "1" + ("}" * 1500)
        with tempfile.TemporaryDirectory() as td:
            dummy_trace = Path(td) / "trace.json"
            dummy_trace.write_text("{}", encoding="utf-8")

            r_ver = run_cli("verify", str(EXAMPLE_V01), str(dummy_trace), "--answers", deep_answers, "--json")
            self.assertEqual(r_ver.returncode, 1, msg=r_ver.stderr)
            self.assertNotIn("Traceback", r_ver.stderr)
            ver_payload = json.loads(r_ver.stdout)
            self.assertEqual(ver_payload["status"], "FAIL")
            self.assertIn("nesting depth", ver_payload["error"])
            self.assertEqual(ver_payload["results"], [])
            self.assertEqual(ver_payload["passed_count"], 0)
            self.assertIsNone(ver_payload["spec_sha256"])
            self.assertIsNone(ver_payload["trace_sha256"])

            r_br = run_cli("compile-brief", str(EXAMPLE_V01), "--answers", deep_answers)
            self.assertEqual(r_br.returncode, 1)
            self.assertNotIn("Traceback", r_br.stderr)
            self.assertIn("nesting depth", r_br.stderr)


if __name__ == "__main__":
    unittest.main()
