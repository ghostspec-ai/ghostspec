"""Regression tests for Codex defensive audit & real-world dogfooding fixes."""

from __future__ import annotations

import copy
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

from ghostspec import sandbox, scrubber, share, validator, verify  # noqa: E402

EXAMPLE_V01 = ROOT / "examples" / "stateful-review-api.ghostspec.json"
EXAMPLE_MT940 = ROOT / "examples" / "amex-to-mt940.ghostspec.json"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run([sys.executable, "-m", "ghostspec.cli", *args], capture_output=True, text=True, env=env)


class TestSecurityHardening(unittest.TestCase):
    def test_publish_static_no_force_never_deletes_existing_directory_and_enforces_privacy_scrub(self) -> None:
        spec = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Existing non-empty directory stays completely intact when force=False
            existing = td_p / "out"
            existing.mkdir()
            sentinel = existing / "important.txt"
            sentinel.write_text("KEEP_ME_SAFE\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                share.publish_static_bundle(spec, EXAMPLE_V01.read_bytes(), existing, force=False)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME_SAFE\n")

            # 1b. Concurrent writer populating out_dir BETWEEN initial check and os.rename MUST NOT be clobbered!
            raced_dest = td_p / "raced_out"
            orig_render = share.render_static_html

            def _racy_render(*a, **kw):
                raced_dest.mkdir(exist_ok=True)
                (raced_dest / "concurrent_writer.txt").write_text("DO_NOT_DELETE\n", encoding="utf-8")
                return orig_render(*a, **kw)

            with mock.patch.object(share, "render_static_html", side_effect=_racy_render):
                with self.assertRaises(ValueError):
                    share.publish_static_bundle(spec, EXAMPLE_V01.read_bytes(), raced_dest, force=False)
            self.assertEqual((raced_dest / "concurrent_writer.txt").read_text(encoding="utf-8"), "DO_NOT_DELETE\n")

            # 2. publish-static blocks spec failing privacy scrub (e.g. client term via --client-terms-file)
            terms_file = td_p / "private-terms.txt"
            terms_file.write_text("# Private denylist\nMarkdown\n", encoding="utf-8")
            dist_dir = td_p / "dist"
            res = run_cli(
                "publish-static", str(EXAMPLE_V01),
                "--out", str(dist_dir),
                "--client-terms-file", str(terms_file),
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("privacy scrub", res.stderr.lower())
            self.assertFalse(dist_dir.exists())

            # 3. publish-static with secret in spec refuses BEFORE running --online package lookup
            leaky = copy.deepcopy(spec)
            leaky["summary"] = "Leaky spec referencing ops@acme-private.nl in summary text."
            leaky_path = td_p / "leaky.ghostspec.json"
            leaky_path.write_text(json.dumps(leaky), encoding="utf-8")
            res2 = run_cli("publish-static", str(leaky_path), "--out", str(dist_dir), "--online")
            self.assertEqual(res2.returncode, 1)
            self.assertIn("privacy scrub", res2.stderr.lower())
            self.assertFalse(dist_dir.exists())

    def test_validator_unhashable_schema_version_exact_bytes_contradictory_mocks_and_online_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)

            # 1. Array-valued schema_version returns structured FAIL (no TypeError)
            bad_sv = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            bad_sv["schema_version"] = ["0.1"]
            p_sv = td_p / "bad_sv.json"
            p_sv.write_text(json.dumps(bad_sv), encoding="utf-8")
            r_sv = validator.validate_file_full(str(p_sv))
            self.assertEqual(r_sv["status"], "FAIL")

            # 2. exact_bytes with non-string expected_output rejected
            bad_eb = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
            bad_eb["acceptance_fixtures"][0]["comparison"] = "exact_bytes"
            bad_eb["acceptance_fixtures"][0]["expected_output"] = {"not": "a string"}
            p_eb = td_p / "bad_eb.json"
            p_eb.write_text(json.dumps(bad_eb), encoding="utf-8")
            self.assertEqual(validator.validate_file_full(str(p_eb))["status"], "FAIL")

            # 3. Contradictory mocks + calls_to count=0 rejected
            bad_contra = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            bad_contra["acceptance_fixtures"][1]["must_not_happen"].append(
                {"calls_to": {"service": "local_llm"}, "count": 0}
            )
            p_contra = td_p / "bad_contra.json"
            p_contra.write_text(json.dumps(bad_contra), encoding="utf-8")
            self.assertEqual(validator.validate_file_full(str(p_contra))["status"], "FAIL")

            # 4. URL userinfo rejected; RFC 5737 doc IP URL allowed in acceptance_fixtures
            bad_ui = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            bad_ui["acceptance_fixtures"][2]["given_input"] = {"url": "https://user:pass@api.example.com/v1"}
            p_ui = td_p / "bad_ui.json"
            p_ui.write_text(json.dumps(bad_ui), encoding="utf-8")
            self.assertEqual(validator.validate_file_full(str(p_ui))["status"], "FAIL")

            ok_docip = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            ok_docip["acceptance_fixtures"][2]["given_input"] = {"url": "http://198.51.100.10:8080/health"}
            p_docip = td_p / "ok_docip.json"
            p_docip.write_text(json.dumps(ok_docip), encoding="utf-8")
            self.assertEqual(validator.validate_file_full(str(p_docip))["status"], "PASS")
            self.assertEqual(scrubber.scrub_file(p_docip)["status"], "CLEAN")

            # 4b. camelCase ASCII keys allowed in v0.1 sequence Data, selectors, inject.key, and absent_key;
            # Ghostspec internal identifiers (op, bind.as, service) remain snake_case-only.
            ok_camel = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            ok_camel["acceptance_fixtures"][1]["steps"][0]["input"] = {"markdownText": "First draft"}
            ok_camel["acceptance_fixtures"][1]["steps"][0]["bind"][0]["at"] = ["body", "documentId"]
            ok_camel["acceptance_fixtures"][1]["steps"][1]["inject"][0]["key"] = "documentId"
            ok_camel["acceptance_fixtures"][1]["steps"][5]["expect"][1]["at"] = ["body", "currentMarkdown"]
            ok_camel["acceptance_fixtures"][1]["must_not_happen"][1]["absent_key"] = "errorMessage"
            p_camel = td_p / "ok_camel.json"
            p_camel.write_text(json.dumps(ok_camel), encoding="utf-8")
            self.assertEqual(validator.validate_file_full(str(p_camel))["status"], "PASS")

            bad_camel_op = copy.deepcopy(ok_camel)
            bad_camel_op["acceptance_fixtures"][1]["steps"][0]["op"] = "createDocument"
            p_bad_op = td_p / "bad_camel_op.json"
            p_bad_op.write_text(json.dumps(bad_camel_op), encoding="utf-8")
            self.assertEqual(validator.validate_file_full(str(p_bad_op))["status"], "FAIL")

            # 5. FIFO passed to validate fails cleanly without blocking
            if hasattr(os, "mkfifo"):
                fifo_path = td_p / "pipe.json"
                os.mkfifo(fifo_path)
                r_fifo = validator.validate_file_full(str(fifo_path))
                self.assertEqual(r_fifo["status"], "FAIL")
                self.assertEqual(r_fifo["findings"][0]["code"], "IO_ERROR")

            # 6. Online lookup rejects empty deps.dev {}, boolean nuget count, malformed OSV vulns, and catches MAL- alias
            spec_online = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            spec_online["manifest"]["reference_packages"] = [
                {"ecosystem": "maven", "name": "org.apache.commons:commons-lang3", "capability_role": "Utils", "required": False},
                {"ecosystem": "nuget", "name": "newtonsoft.json", "capability_role": "JSON", "required": False},
                {"ecosystem": "pypi", "name": "evil-alias-pkg", "capability_role": "Alias malware check", "required": False},
            ]
            def bad_upstream(url: str, data=None, timeout=8.0):
                if "api.osv.dev" in url:
                    pkg_name = (data or {}).get("package", {}).get("name")
                    if pkg_name == "evil-alias-pkg":
                        return 200, {"vulns": [{"id": "GHSA-1234", "aliases": ["MAL-2026-9999"]}]}
                    if pkg_name == "newtonsoft.json":
                        return 200, {"vulns": "malformed-not-a-list"}
                    return 200, {"vulns": []}
                if "api.deps.dev" in url:
                    return 200, {}  # missing packageKey -> must be UNKNOWN / INCOMPLETE
                if "api.nuget.org" in url:
                    return 200, {"count": True}  # bool is not valid count -> must be UNKNOWN / INCOMPLETE
                if "pypi.org" in url:
                    return 200, {"info": {"name": "evil-alias-pkg"}, "releases": {}}
                return 404, None

            with mock.patch.object(validator, "http_json", side_effect=bad_upstream):
                reps, findings = validator.verify_packages_online(spec_online)
            by_eco = {r["ecosystem"]: r for r in reps}
            self.assertEqual(by_eco["maven"]["policy_result"], "INCOMPLETE")
            self.assertEqual(by_eco["nuget"]["policy_result"], "INCOMPLETE")
            self.assertEqual(by_eco["pypi"]["policy_result"], "BLOCKED")
            # 6b. Malformed OSV vuln entry (missing id) -> INCOMPLETE; oversized npm packument -> /latest fallback -> REVIEW_REQUIRED
            spec_osv_npm = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            spec_osv_npm["manifest"]["reference_packages"] = [
                {"ecosystem": "pypi", "name": "bad-osv-entry", "capability_role": "OSV record check", "required": False},
                {"ecosystem": "npm", "name": "openai", "capability_role": "Large packument fallback check", "required": False},
            ]
            def osv_npm_stub(url: str, data=None, timeout=8.0):
                if "api.osv.dev" in url:
                    pkg_name = (data or {}).get("package", {}).get("name")
                    if pkg_name == "bad-osv-entry":
                        return 200, {"vulns": [{"aliases": "not-a-list"}]}  # missing id + bad aliases
                    return 200, {"vulns": []}
                if "pypi.org" in url:
                    return 200, {"info": {"name": "bad-osv-entry"}, "releases": {}}
                if url.endswith("/openai"):
                    return 0, {"error": "response exceeded size limit"}
                if url.endswith("/openai/latest"):
                    return 200, {"name": "openai", "version": "4.0.0", "scripts": {"build": "tsc"}}
                return 404, None

            with mock.patch.object(validator, "http_json", side_effect=osv_npm_stub):
                reps2, _ = validator.verify_packages_online(spec_osv_npm)
            by_name = {r["name"]: r for r in reps2}
            self.assertEqual(by_name["bad-osv-entry"]["policy_result"], "INCOMPLETE")
            self.assertEqual(by_name["openai"]["identity_status"], "REGISTRY_CONFIRMED")
            self.assertEqual(by_name["openai"]["policy_result"], "REVIEW_REQUIRED")
            self.assertEqual(by_name["openai"]["install_scripts"], [])

    def test_scrubber_malformed_json_ipv6_auth_headers_and_extract_claude_rules_skip_testdata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Malformed .json file fails closed (MALFORMED_SPEC_JSON)
            bad_json = td_p / "broken.ghostspec.json"
            bad_json.write_text('{"id": "x", "broken": ', encoding="utf-8")
            r_bad = scrubber.scrub_file(bad_json)
            self.assertEqual(r_bad["status"], "LEAKS_DETECTED")
            self.assertTrue(any(f["code"] == "MALFORMED_SPEC_JSON" for f in r_bad["findings"]))

            # 2. Private IPv6, Authorization header, credential URL caught and redacted; high-entropy redacted
            sample = "Reach fd12:3456::1 with Authorization: Bearer AbCdEfGh1234567890 and https://alice:s3cr3t@api.example.com and tok X9kL2mN8pQ4rS7tV1wY5zA3bC6dE"
            f_txt = scrubber.scrub_text(sample)
            codes = {f["code"] for f in f_txt}
            self.assertIn("INTERNAL_IP_LEAK", codes)
            self.assertIn("SECRET_LEAK", codes)
            red = scrubber.redact_spans(sample)
            self.assertNotIn("fd12:3456::1", red)
            self.assertNotIn("s3cr3t", red)
            self.assertNotIn("AbCdEfGh1234567890", red)
            self.assertNotIn("X9kL2mN8pQ4rS7tV1wY5zA3bC6dE", red)

            # 3. extract-signals picks up .claude/rules/*.md, ignores .claude/settings.local.json and testdata/ manifests
            repo = td_p / "sample-repo"
            (repo / ".claude" / "rules").mkdir(parents=True)
            (repo / "testdata" / "fake-node").mkdir(parents=True)
            (repo / ".claude" / "rules" / "data-rules.md").write_text("Ranking rule: points + comments * 0.75\n", encoding="utf-8")
            (repo / ".claude" / "settings.local.json").write_text('{"secret": "AKIAIOSFODNN7EXAMPLE"}\n', encoding="utf-8")
            (repo / "testdata" / "fake-node" / "package.json").write_text('{"dependencies": {"fake-fixture-pkg": "1.0.0"}}\n', encoding="utf-8")
            (repo / "package.json").write_text('{"dependencies": {"real-pkg": "1.0.0"}}\n', encoding="utf-8")

            sig_counts = scrubber.extract_signals(repo)
            self.assertEqual(sig_counts["counts"]["agent_docs"], 1)
            self.assertEqual(sig_counts["counts"]["dependency_manifests"], 1)
            self.assertEqual(sig_counts["counts"]["content_reads_performed"], 0)

            sig_exc = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertIn(".claude/rules/data-rules.md", sig_exc["agent_docs"])
            self.assertEqual(sig_exc["dependency_names"], {"package.json": ["real-pkg"]})
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(sig_exc))

    def test_verify_allows_long_real_response_strings_blocks_surrogates_and_never_echoes_dup_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. >240-char real markdown response field + finite float passes verify (markdown_response regression)
            long_md = "# Revision Brief\n" + ("Detailed summary text. " * 20)
            self.assertGreater(len(long_md), 240)
            trace = {
                "trace_version": "0.1",
                "spec_id": "stateful-review-api",
                "adapter": "real-http-adapter/0.1",
                "cases": {
                    "F-1": {
                        "steps": [{
                            "op": "get_inbox",
                            "input": {"authenticated": False},
                            "response": {"status": 401, "body": {"error": "unauthorized", "detail": long_md, "latency_ms": 1.25}},
                        }],
                        "observed_calls": {"service:local_llm": 0},
                    },
                    "F-2": {
                        "steps": [
                            {"op": "create_document", "input": {"markdown": "First draft"}, "response": {"status": 201, "body": {"id": "d1", "content_hash": "h1"}}},
                            {"op": "start_session", "input": {"document_id": "d1", "content_hash": "h1"}, "response": {"status": 201, "body": {"id": "s1"}}},
                            {"op": "update_document", "input": {"document_id": "d1", "markdown": "Second draft"}, "response": {"status": 200, "body": {"id": "d1"}}},
                            {"op": "finalize", "input": {"session_id": "s1"}, "response": {"status": 200, "body": {"conflict_copy_document_id": "c1", "summary_markdown": long_md}}},
                            {"op": "read_document", "input": {"document_id": "c1"}, "response": {"status": 200, "body": {"current_markdown": "Second draft", "source": "conflict-copy"}}},
                            {"op": "read_document", "input": {"document_id": "d1"}, "response": {"status": 200, "body": {"current_markdown": "Second draft", "source": "author"}}},
                        ],
                        "observed_calls": {"service:local_llm": 1},
                    },
                    "F-3": {"actual_output": {"status": 200, "body": {"ok": True}}},
                },
            }
            tp = td_p / "trace_ok.json"
            tp.write_text(json.dumps(trace), encoding="utf-8")
            rec = verify.verify_trace_file(str(EXAMPLE_V01), str(tp))
            self.assertEqual(rec["status"], "PASS", msg=rec)

            # 2. Duplicate JSON key in trace fails WITHOUT echoing raw secret key name
            tp_dup = td_p / "trace_dup.json"
            tp_dup.write_text('{"SECRET_KEY_NO_ECHO": 1, "SECRET_KEY_NO_ECHO": 2}', encoding="utf-8")
            rec_dup = verify.verify_trace_file(str(EXAMPLE_V01), str(tp_dup))
            self.assertEqual(rec_dup["status"], "FAIL")
            self.assertNotIn("SECRET_KEY_NO_ECHO", json.dumps(rec_dup))

            # 3. Lone surrogate in trace rejected
            tp_sur = td_p / "trace_sur.json"
            tp_sur.write_text('{"trace_version":"0.1","spec_id":"stateful-review-api","adapter":"a","cases":{"x":"\\ud800"}}', encoding="utf-8")
            rec_sur = verify.verify_trace_file(str(EXAMPLE_V01), str(tp_sur))
            self.assertEqual(rec_sur["status"], "FAIL")

            # 4. Unexpected positive observed_calls on unmocked target fails; invalid counter value does NOT echo key
            trace_extra = copy.deepcopy(trace)
            trace_extra["cases"]["F-1"]["observed_calls"]["domain:evil.example.com"] = 1
            tp_ex = td_p / "trace_extra.json"
            tp_ex.write_text(json.dumps(trace_extra), encoding="utf-8")
            rec_ex = verify.verify_trace_file(str(EXAMPLE_V01), str(tp_ex))
            self.assertEqual(rec_ex["status"], "FAIL")
            self.assertNotIn("evil.example.com", json.dumps(rec_ex))

            trace_bad_cnt = copy.deepcopy(trace)
            trace_bad_cnt["cases"]["F-1"]["observed_calls"]["service:SECRET_KEY_TAG"] = -1
            tp_bc = td_p / "trace_bad_cnt.json"
            tp_bc.write_text(json.dumps(trace_bad_cnt), encoding="utf-8")
            rec_bc = verify.verify_trace_file(str(EXAMPLE_V01), str(tp_bc))
            self.assertEqual(rec_bc["status"], "FAIL")
            self.assertNotIn("SECRET_KEY_TAG", json.dumps(rec_bc))

    @unittest.skipIf(os.name == "nt", "POSIX sandbox staging / FIFO / Seatbelt checks")
    def test_sandbox_staging_traversal_fifo_overlap_and_nonfinite_timeout(self) -> None:
        spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Non-finite timeout rejected
            for bad_t in (float("nan"), float("inf"), -1.0, 0.0):
                with self.assertRaises(ValueError):
                    sandbox.run_sandboxed(spec, ["/usr/bin/true"], dry_run_grants=True, timeout=bad_t)

            # 2. Raw '..' in --stage rejected before normalization
            sub = td_p / "sub"
            sub.mkdir()
            (td_p / "a.txt").write_text("hi\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{sub}/../a.txt"], None)

            # 3. FIFO in --stage rejected without blocking
            fifo = td_p / "named.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([str(fifo)], None)

            # 4. Overlapping --stage destinations rejected in dry-run preview too
            f1 = td_p / "f1.txt"
            f2 = td_p / "f2.txt"
            f1.write_text("1", encoding="utf-8")
            f2.write_text("2", encoding="utf-8")
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{f1}:same.txt", f"{f2}:SAME.txt"], None)

            # 5. Forbidden ancestor .git in --stage source rejected
            git_dir = td_p / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text("[core]\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([str(git_dir / "config")], None)

            # 6. macOS rejects --allow-isolated-loopback honestly (exit 2) and timeout kills surviving grandchildren
            if platform.system() == "Darwin":
                rc = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--allow-isolated-loopback", "--dry-run-grants")
                self.assertEqual(rc.returncode, 2)

                # Spawn leader + grandchild writing readiness marker then delayed marker after 1.8s; timeout at 0.8s kills entire group
                delayed_script = (
                    "import subprocess, sys, time\n"
                    "subprocess.Popen([sys.executable, '-c', \"import pathlib, time; pathlib.Path('GRANDCHILD_STARTED').write_text('1'); time.sleep(1.8); pathlib.Path('LEAKED_AFTER_TIMEOUT').write_text('x')\"])\n"
                    "time.sleep(10)\n"
                )
                rc_to = run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--timeout", "0.8", "--keep-dir",
                    "--", sys.executable, "-c", delayed_script,
                )
                self.assertEqual(rc_to.returncode, 124)
                import re, shutil, time
                m = re.search(r"Kept sandbox dir:\s*(.+)", rc_to.stderr)
                self.assertIsNotNone(m)
                kept = Path(m.group(1).strip())
                try:
                    self.assertTrue((kept / "workspace" / "GRANDCHILD_STARTED").exists())
                    time.sleep(2.0)
                    self.assertFalse((kept / "workspace" / "LEAKED_AFTER_TIMEOUT").exists())
                finally:
                    shutil.rmtree(kept, ignore_errors=True)

            # 7. File-vs-dir and nested empty-dir-under-file collisions rejected in dry-run preview too
            dir_a = td_p / "dir_a"
            dir_a.mkdir()
            (dir_a / "inside.txt").write_text("x", encoding="utf-8")
            empty_dir = td_p / "empty_dir"
            empty_dir.mkdir()
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{dir_a}:same_slot", f"{f1}:same_slot"], None)
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{f1}:same_slot", f"{dir_a}:same_slot"], None)
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{f1}:slot", f"{empty_dir}:slot/child"], None)
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{dir_a}:Sub", f"{empty_dir}:sub"], None)

    @unittest.skipIf(os.name == "nt", "POSIX atomic directory swap, symlink, and FIFO checks")
    def test_atomic_force_swap_bundle_guard_and_symlink_ancestors(self) -> None:
        spec_v01 = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
        spec_mt = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. --force refuses to wipe an arbitrary non-Ghostspec directory
            unrelated = td_p / "important_project"
            unrelated.mkdir()
            (unrelated / "README.txt").write_text("DO_NOT_DELETE", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                share.publish_static_bundle(spec_v01, EXAMPLE_V01.read_bytes(), unrelated, force=True)
            self.assertIn("not an unmodified identified Ghostspec static bundle", str(ctx.exception))
            self.assertEqual((unrelated / "README.txt").read_text(encoding="utf-8"), "DO_NOT_DELETE")

            # 2. --force atomically swaps an unmodified Ghostspec bundle, and REFUSES a user-modified bundle!
            bundle_dir = td_p / "dist_share"
            share.publish_static_bundle(spec_v01, EXAMPLE_V01.read_bytes(), bundle_dir, force=False)
            info2 = share.publish_static_bundle(spec_mt, EXAMPLE_MT940.read_bytes(), bundle_dir, force=True)
            self.assertEqual(info2["files"][0], "amex-to-mt940.ghostspec.json")
            self.assertFalse((bundle_dir / "stateful-review-api.ghostspec.json").exists())
            leftovers = [p.name for p in td_p.iterdir() if p.name.startswith(".ghostspec-")]
            self.assertEqual(leftovers, [])
            # Tamper with <id>.md inside bundle_dir -> SHA256SUMS digest check must refuse --force!
            (bundle_dir / "amex-to-mt940.md").write_text("# User edited notes\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                share.publish_static_bundle(spec_v01, EXAMPLE_V01.read_bytes(), bundle_dir, force=True)
            self.assertEqual((bundle_dir / "amex-to-mt940.md").read_text(encoding="utf-8"), "# User edited notes\n")

            # 3. Symlink parent directory rejected across publish-static and CLI -o
            real_parent = td_p / "real_parent"
            real_parent.mkdir()
            sym_parent = td_p / "sym_parent"
            sym_parent.symlink_to(real_parent)
            with self.assertRaises(ValueError):
                share.publish_static_bundle(spec_v01, EXAMPLE_V01.read_bytes(), sym_parent / "out", force=False)
            r_cli = run_cli("render", str(EXAMPLE_MT940), "-o", str(sym_parent / "SPEC.md"))
            self.assertNotEqual(r_cli.returncode, 0)

            # 4. Forced CLI output refuses existing FIFO destinations
            fifo_dst = td_p / "existing.fifo"
            os.mkfifo(fifo_dst)
            r_fifo = run_cli("render", str(EXAMPLE_MT940), "-o", str(fifo_dst))
            self.assertNotEqual(r_fifo.returncode, 0)
            self.assertTrue(fifo_dst.is_fifo())

            # 5. Markdown escaping neutralizes GFM autolinks (URLs, www, emails) & preserves code-span edge spaces
            esc = share.escape_md("Visit https://evil.example/x or www.evil.example or bob@evil.example")
            self.assertNotIn("https://", esc)
            self.assertNotIn("www.", esc)
            self.assertNotIn("bob@evil", esc)
            self.assertEqual(share.escape_code_span(""), "")
            self.assertEqual(share.escape_code_span(" padded "), "`  padded  `")
            self.assertEqual(share.escape_code_span("`lead"), "`` `lead ``")

    def test_counts_only_zero_read_proof_redacted_findings_and_verify_binding(self) -> None:
        import builtins
        import subprocess as sp

        # 1. Scrubber findings & paths & audit card never echo private client terms, raw internal IPs, or internal domains
        secret_term = "UltraSecretProjectOmega"
        raw_text = f"Call https://ops.corp.internal at 10.42.99.7 for {secret_term}"
        findings = scrubber.scrub_text(raw_text, client_terms=[secret_term])
        blob = json.dumps(findings)
        self.assertNotIn(secret_term, blob)
        self.assertNotIn("10.42.99.7", blob)
        self.assertNotIn("ops.corp.internal", blob)
        codes = {f["code"] for f in findings}
        self.assertTrue({"INTERNAL_IP_LEAK", "INTERNAL_DOMAIN_LEAK", "CLIENT_TERM_LEAK"}.issubset(codes))

        # Untrusted JSON key holding a client term does NOT leak in descendant finding paths
        nested_secret = {secret_term: {"ops.corp.internal": "10.42.99.7"}}
        nested_findings = scrubber.scrub_structured_json(nested_secret, client_terms=[secret_term])
        nested_blob = json.dumps(nested_findings)
        self.assertNotIn(secret_term, nested_blob)
        self.assertNotIn("ops.corp.internal", nested_blob)
        self.assertNotIn("10.42.99.7", nested_blob)

        with tempfile.TemporaryDirectory() as td:
            # Duplicate-key JSON parse error during scrub_file does NOT echo the duplicate key name
            dup_p = Path(td) / "dup.ghostspec.json"
            dup_p.write_text('{"SECRET_DUP_KEY_99": 1, "SECRET_DUP_KEY_99": 2}', encoding="utf-8")
            dup_res = scrubber.scrub_file(dup_p)
            self.assertEqual(dup_res["status"], "LEAKS_DETECTED")
            self.assertNotIn("SECRET_DUP_KEY_99", json.dumps(dup_res))

            # Audit card redacts internal hosts, client terms, and non-string/invalid-enum secret dicts
            spec_leak = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
            spec_leak["summary"] = f"Calls https://ops.corp.internal for {secret_term}"
            spec_leak["manifest"]["local_services"][0]["protocol"] = {"password": "RealProdPassword!987"}
            spec_leak["manifest"]["reference_packages"][0]["ecosystem"] = secret_term
            spec_leak["manifest"]["env_vars"][0]["name"] = {"secret_token": "SuperSecretEnvObj99"}
            leak_p = Path(td) / "leak.ghostspec.json"
            leak_p.write_text(json.dumps(spec_leak), encoding="utf-8")
            leak_res = scrubber.scrub_file(leak_p, client_terms=[secret_term])
            leak_blob = json.dumps(leak_res)
            self.assertNotIn("ops.corp.internal", leak_blob)
            self.assertNotIn(secret_term, leak_blob)
            self.assertNotIn("RealProdPassword!987", leak_blob)
            self.assertNotIn("SuperSecretEnvObj99", leak_blob)

        # 2. extract_signals(counts_only=True) performs ZERO content opens and ZERO subprocess invocations
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "private-repo"
            repo.mkdir()
            (repo / ".git").mkdir()
            (repo / "AGENTS.md").write_text("TOP SECRET CLIENT NOTES\n", encoding="utf-8")
            (repo / "pyproject.toml").write_text('[project]\ndependencies = ["httpx"]\n', encoding="utf-8")
            (repo / "test_app.py").write_text("# TODO: secret workaround\n", encoding="utf-8")
            (repo / ".claude" / "rules").mkdir(parents=True)
            (repo / ".claude" / "rules" / "untracked.md").write_text("UNTRACKED_RULE_SECRET\n", encoding="utf-8")

            spy_calls = {"n": 0}
            real_os_open = os.open

            def _forbid(*_a: object, **_kw: object) -> None:
                spy_calls["n"] += 1
                raise AssertionError("counts_only must never open file contents or spawn subprocesses!")

            def _allow_dir_open_only(path: object, flags: int, *args: object, **kwargs: object) -> int:
                if not (flags & os.O_DIRECTORY):
                    spy_calls["n"] += 1
                    raise AssertionError(f"counts_only opened non-directory {path!r} (flags={flags:#x})!")
                return real_os_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

            with mock.patch.object(builtins, "open", _forbid), \
                 mock.patch.object(os, "open", side_effect=_allow_dir_open_only), \
                 mock.patch.object(os, "read", _forbid), \
                 mock.patch.object(sp, "Popen", _forbid), \
                 mock.patch.object(sp, "run", _forbid):
                counts = scrubber.extract_signals(repo, counts_only=True)
            self.assertEqual(spy_calls["n"], 0)
            self.assertEqual(counts["mode"], "counts_only")
            self.assertEqual(counts["counts"]["content_reads_performed"], 0)
            self.assertEqual(counts["counts"]["agent_docs"], 2)
            self.assertEqual(counts["counts"]["dependency_manifests"], 1)
            self.assertEqual(counts["counts"]["test_files"], 1)

            # Failed `git ls-files -z` OR trailing-space tracked entry must NOT admit untracked .claude/rules/untracked.md
            with mock.patch.object(scrubber, "_run_git_bounded", return_value=(b"", True)):
                exc_res = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertTrue(exc_res["totals"]["git_collection_incomplete"])
            self.assertNotIn("UNTRACKED_RULE_SECRET", json.dumps(exc_res))

            with mock.patch.object(
                scrubber, "_run_git_bounded", return_value=(b".claude/rules/untracked.md \x00", False)
            ):
                exc_sp = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertNotIn("UNTRACKED_RULE_SECRET", json.dumps(exc_sp))

        # 3. Verify rejects unknown extra cases, mismatched spec_sha256/choices, and strictly distinguishes unordered types
        self.assertTrue(verify._unordered_match([1, True, 1.0, {"a": 2}], [{"a": 2}, 1.0, True, 1]))
        self.assertFalse(verify._unordered_match([1, True], [1, 1]))
        self.assertFalse(verify._unordered_match([1, 1.0], [1, 1]))

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            base_trace = {
                "trace_version": "0.1",
                "spec_id": "amex-to-mt940",
                "adapter": "pytest/1.0",
                "cases": {},
            }
            # Unknown extra fixture ID rejected without echoing untrusted key
            t_extra = copy.deepcopy(base_trace)
            t_extra["cases"]["SECRET_UNTRUSTED_CASE_KEY"] = {"actual_output": "x"}
            p_ex = td_p / "extra.json"
            p_ex.write_text(json.dumps(t_extra), encoding="utf-8")
            rec_ex = verify.verify_trace_file(str(EXAMPLE_MT940), str(p_ex))
            self.assertEqual(rec_ex["status"], "FAIL")
            self.assertNotIn("SECRET_UNTRUSTED_CASE_KEY", json.dumps(rec_ex))

            # Mismatched spec_sha256 rejected
            t_sha = copy.deepcopy(base_trace)
            t_sha["spec_sha256"] = "0" * 64
            p_sha = td_p / "bad_sha.json"
            p_sha.write_text(json.dumps(t_sha), encoding="utf-8")
            rec_sha = verify.verify_trace_file(str(EXAMPLE_MT940), str(p_sha))
            self.assertEqual(rec_sha["status"], "FAIL")
            self.assertIn("spec_sha256", rec_sha["error"])

    def test_online_all_11_ecosystems_and_transient_retry(self) -> None:
        base_spec = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
        base_spec["manifest"]["reference_packages"] = [
            {"ecosystem": "npm", "name": "openai", "reason": "test large packument"},
            {"ecosystem": "pypi", "name": "httpx", "reason": "test tz-naive timestamp"},
            {"ecosystem": "cargo", "name": "clap", "reason": "test deps.dev match"},
            {"ecosystem": "go", "name": "github.com/spf13/cobra", "reason": "test deps.dev"},
            {"ecosystem": "maven", "name": "org.junit.jupiter:junit-jupiter", "reason": "test deps.dev"},
            {"ecosystem": "rubygems", "name": "nokogiri", "reason": "test rubygems"},
            {"ecosystem": "nuget", "name": "Newtonsoft.Json", "reason": "test nuget"},
            {"ecosystem": "composer", "name": "monolog/monolog", "reason": "test composer"},
            {"ecosystem": "homebrew", "name": "jq", "reason": "test brew"},
            {"ecosystem": "spm", "name": "gonzalezreal/swift-markdown-ui", "reason": "test spm"},
            {"ecosystem": "system_cli", "name": "sqlite3", "reason": "test cli"},
        ]

        def fake_http(url: str, data: dict | None = None, timeout: float = 8.0) -> tuple[int, object]:
            if url == "https://api.osv.dev/v1/query":
                return 200, {}
            if url == "https://registry.npmjs.org/openai":
                return 0, {"error": "response exceeded size limit"}
            if url == "https://registry.npmjs.org/openai/latest":
                return 200, {"name": "openai", "scripts": {}}
            if url == "https://pypi.org/pypi/httpx/json":
                return 200, {"info": {"name": "httpx"}, "releases": {"0.1": [{"upload_time_iso_8601": "2020-01-01T00:00:00"}], "bad": "ignored"}}
            if url.startswith("https://api.deps.dev/v3/systems/CARGO/packages/"):
                return 200, {"packageKey": {"system": "CARGO", "name": "clap"}}
            if url.startswith("https://api.deps.dev/v3/systems/GO/packages/"):
                return 200, {"packageKey": {"system": "GO", "name": "github.com/spf13/cobra"}}
            if url.startswith("https://api.deps.dev/v3/systems/MAVEN/packages/"):
                return 200, {"packageKey": {"system": "MAVEN", "name": "org.junit.jupiter:junit-jupiter"}}
            if url == "https://rubygems.org/api/v1/gems/nokogiri.json":
                return 200, {"name": "nokogiri"}
            if url == "https://api.nuget.org/v3/registration5-semver1/newtonsoft.json/index.json":
                return 200, {"count": 1, "items": [{"@id": "https://api.nuget.org/v3/registration5-semver1/newtonsoft.json/page.json"}]}
            if url == "https://repo.packagist.org/p2/monolog/monolog.json":
                return 200, {"packages": {"monolog/monolog": [{"version": "3.0.0"}]}}
            if url == "https://formulae.brew.sh/api/formula/jq.json":
                return 200, {"name": "jq"}
            if url == "https://api.github.com/repos/gonzalezreal/swift-markdown-ui":
                return 200, {"full_name": "gonzalezreal/swift-markdown-ui", "private": False, "created_at": "2020-06-01T00:00:00Z"}
            return 404, None

        with mock.patch.object(validator, "http_json", side_effect=fake_http):
            reports, _findings = validator.verify_packages_online(base_spec)
        by_eco = {r["ecosystem"]: r for r in reports}
        self.assertEqual(by_eco["npm"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["pypi"]["policy_result"], "ALLOW_NAME_ONLY")
        self.assertEqual(by_eco["cargo"]["identity_status"], "INDEXED")
        self.assertEqual(by_eco["go"]["identity_status"], "INDEXED")
        self.assertEqual(by_eco["maven"]["identity_status"], "INDEXED")
        self.assertEqual(by_eco["rubygems"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["nuget"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["composer"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["homebrew"]["identity_status"], "REGISTRY_CONFIRMED")
        self.assertEqual(by_eco["spm"]["identity_status"], "SOURCE_REPO")
        self.assertEqual(by_eco["system_cli"]["policy_result"], "HOST_CLI_SIGN_OFF")

        # Transient 503 retry inside http_json succeeds on attempt 2
        import urllib.error

        class _FakeResp:
            status = 200
            def __init__(self) -> None:
                self._buf = b'{"ok": true}'
            def read(self, n: int = -1) -> bytes:
                if not self._buf:
                    return b""
                if n < 0 or n >= len(self._buf):
                    out, self._buf = self._buf, b""
                    return out
                out, self._buf = self._buf[:n], self._buf[n:]
                return out
            def __enter__(self) -> "_FakeResp":
                return self
            def __exit__(self, *_a: object) -> None:
                return None

        calls = {"n": 0}
        def _flaky_open(req: object, timeout: float = 8.0) -> _FakeResp:
            calls["n"] += 1
            if calls["n"] == 1:
                raise urllib.error.HTTPError("https://api.osv.dev/v1/query", 503, "Service Unavailable", None, None)
            return _FakeResp()

        with mock.patch.object(validator._NO_REDIRECT_OPENER, "open", side_effect=_flaky_open):
            st, body = validator.http_json("https://api.osv.dev/v1/query", {"package": {}}, timeout=5.0)
        self.assertEqual(st, 200)
        self.assertEqual(body, {"ok": True})
        self.assertEqual(calls["n"], 2)

    def test_round1_seatbelt_tmp_unix_sock_unicode_url_deadline_and_synthetic_grammar(self) -> None:
        import re
        import shutil
        import time

        # 1. Default-ignorable Unicode (incl. CGJ U+034F, FVS4 U+180F), combining-mark abuse (Mn/Me/Mc), and URL/IDN checks
        for bad_ch in ("\u034f", "\u180f", "\u3164", "\ufe0f", "\u2028", "\u2800", "a\u0301\u0302\u0303\u0304", "a\u0903\u0903\u0903\u0903"):
            f_u = validator.check_text_hygiene(f"hello{bad_ch}world", "$.summary")
            self.assertTrue(any(x["severity"] == "BLOCK" for x in f_u), msg=f"Should block {bad_ch!r}")

        base = json.loads(EXAMPLE_V01.read_text(encoding="utf-8"))
        for bad_url in (
            "gopher://example.com/1",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "data:,hello",
            "https:///etc/passwd",
            "https://[::1]/admin",
            "https://api.example.com:0/v1",
            "https://\u0430pi.example.com/v1",  # Cyrillic 'а' homograph
            "https://\u212a.example.com/v1",    # Kelvin sign U+212A folds to 'k' on .lower()
        ):
            s = copy.deepcopy(base)
            s["summary"] = f"Check {bad_url} now"
            res = validator.validate_bytes_full(json.dumps(s).encode("utf-8"))
            self.assertEqual(res["status"], "FAIL", msg=f"Should reject {bad_url!r}")

        # Duplicate JSON key error in validate_bytes_full never echoes untrusted key text
        res_dup = validator.validate_bytes_full(b'{"SECRET_DUP_VAL_KEY": 1, "SECRET_DUP_VAL_KEY": 2}')
        self.assertEqual(res_dup["status"], "FAIL")
        self.assertNotIn("SECRET_DUP_VAL_KEY", json.dumps(res_dup["findings"]))

        # Untrusted JSON key text never leaks into validator finding paths, and finding cap is strictly <= 200
        s_key = copy.deepcopy(base)
        s_key["acceptance_fixtures"][0]["steps"][0]["input"] = {"SECRET_VAL_KEY_XYZ": "gopher://evil.example/x"}
        res_key = validator.validate_bytes_full(json.dumps(s_key).encode("utf-8"))
        self.assertEqual(res_key["status"], "FAIL")
        self.assertNotIn("SECRET_VAL_KEY_XYZ", json.dumps(res_key["findings"]))

        # 2. Whole-request deadline in http_json cuts off a hung open()/DNS call cleanly
        def _hung_open(*_a: object, **_kw: object) -> object:
            time.sleep(2.0)
            return None

        t0 = time.monotonic()
        with mock.patch.object(validator._NO_REDIRECT_OPENER, "open", side_effect=_hung_open):
            st_to, body_to = validator.http_json("https://api.osv.dev/v1/query", {"package": {}}, timeout=0.15, max_retries=0)
        elapsed = time.monotonic() - t0
        self.assertEqual(st_to, 0)
        self.assertEqual(body_to, {"error": "timeout"})
        self.assertLess(elapsed, 0.8)

        # 3. Strict synthetic placeholder grammar blocks ordinary words ('democracy') & disguised high-entropy secrets
        self.assertTrue(scrubber.is_explicit_synthetic_value("synthetic-webhook-key-001"))
        self.assertTrue(scrubber.is_explicit_synthetic_value("Bearer target_api_token_abcdef1234567890"))
        self.assertFalse(scrubber.is_explicit_synthetic_value("democracy"))
        self.assertFalse(scrubber.is_explicit_synthetic_value("examples"))
        self.assertFalse(scrubber.is_explicit_synthetic_value("test-Ab9xK2mQ7pL4vN8wR3zY5cT1"))
        self.assertFalse(scrubber.is_explicit_synthetic_value("example-" + "sk_" + "live_" + "0123456789abcdef0123456789"))

        # Hard-linked file skipped during excerpt extraction
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            outside = td_p / "outside_secret.md"
            outside.write_text("OUTSIDE_HARDLINK_SECRET_999\n", encoding="utf-8")
            repo = td_p / "repo"
            repo.mkdir()
            os.link(outside, repo / "AGENTS.md")
            exc = scrubber.extract_signals(repo, include_excerpts=True)
            self.assertNotIn("OUTSIDE_HARDLINK_SECRET_999", json.dumps(exc))

        # 4. Live macOS Seatbelt independent checks: /tmp, /var/tmp, /var/folders, parent listing,
        #    AF_UNIX inside writable workspace, POSIX shm IPC, env strip, AND early-exit descendant kill!
        if platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists():
            with tempfile.TemporaryDirectory(dir="/tmp", prefix="ghostspec-host-tmp-") as td_tmp, \
                 tempfile.TemporaryDirectory(dir="/var/tmp", prefix="ghostspec-host-vartmp-") as td_vartmp, \
                 tempfile.TemporaryDirectory(prefix="ghostspec-host-vf-") as td_vf:
                tmp_secret = Path(td_tmp) / "host_tmp.secret"
                tmp_secret.write_text("HOST_TMP_CANARY", encoding="utf-8")
                vartmp_secret = Path(td_vartmp) / "host_vartmp.secret"
                vartmp_secret.write_text("HOST_VARTMP_CANARY", encoding="utf-8")
                vf_secret = Path(td_vf) / "host_vf.secret"
                vf_secret.write_text("HOST_VF_CANARY", encoding="utf-8")
                probe = (
                    "import os, pathlib, socket, sys\n"
                    "from multiprocessing import shared_memory\n"
                    "assert 'SSH_AUTH_SOCK' not in os.environ\n"
                    "assert 'AWS_SECRET_ACCESS_KEY' not in os.environ\n"
                    "assert 'PYTHONPATH' not in os.environ\n"
                    # Independent temp-dir read denials
                    f"for p in ({str(tmp_secret)!r}, {str(vartmp_secret)!r}, {str(vf_secret)!r}):\n"
                    "  try:\n"
                    "    pathlib.Path(p).read_text()\n"
                    "    sys.exit(91)\n"
                    "  except PermissionError:\n"
                    "    pass\n"
                    # Parent directory listing denied while ancestor metadata + getcwd succeed
                    "ws = pathlib.Path.cwd()\n"
                    "assert os.stat(ws.parent).st_ino > 0\n"
                    "try:\n"
                    "  os.listdir(ws.parent)\n"
                    "  sys.exit(92)\n"
                    "except PermissionError:\n"
                    "  pass\n"
                    # AF_UNIX bind inside writable workspace itself denied specifically by (deny network*)
                    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                    "try:\n"
                    "  s.bind('local.sock')\n"
                    "  sys.exit(93)\n"
                    "except PermissionError:\n"
                    "  pass\n"
                    "finally:\n"
                    "  s.close()\n"
                    # POSIX shared memory IPC denied by (deny ipc-posix-shm*)
                    "try:\n"
                    "  shm = shared_memory.SharedMemory(create=True, size=64)\n"
                    "  shm.close(); shm.unlink()\n"
                    "  sys.exit(94)\n"
                    "except PermissionError:\n"
                    "  pass\n"
                    "assert pathlib.Path('behavioral_brief.json').is_file()\n"
                    "pathlib.Path('ok.txt').write_text('ok')\n"
                    "print('DARWIN_SEATBELT_INDEPENDENT_OK')\n"
                )
                env = dict(
                    os.environ,
                    SSH_AUTH_SOCK="/tmp/fake-ssh.sock",
                    AWS_SECRET_ACCESS_KEY="CANARY_AWS_SECRET",
                    PYTHONPATH=str(ROOT / "src"),
                )
                rc = subprocess.run(
                    [sys.executable, "-m", "ghostspec.cli", "run-sandboxed", str(EXAMPLE_MT940), "--", sys.executable, "-c", probe],
                    capture_output=True, text=True, env=env,
                )
                self.assertEqual(rc.returncode, 0, msg=rc.stderr + rc.stdout)
                self.assertIn("DARWIN_SEATBELT_INDEPENDENT_OK", rc.stdout)

                # Early-exiting leader with background child: launcher must tear down surviving pgrp child!
                early_script = (
                    "import subprocess, sys, time\n"
                    "subprocess.Popen([sys.executable, '-c', \"import pathlib, time; pathlib.Path('BG_STARTED').write_text('1'); time.sleep(1.2); pathlib.Path('BG_SURVIVED').write_text('x')\"])\n"
                    "for _ in range(40):\n"
                    "  import pathlib\n"
                    "  if pathlib.Path('BG_STARTED').exists(): break\n"
                    "  time.sleep(0.05)\n"
                )
                rc_early = run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940), "--keep-dir",
                    "--", sys.executable, "-c", early_script,
                )
                self.assertEqual(rc_early.returncode, 0, msg=rc_early.stderr + rc_early.stdout)
                m_e = re.search(r"Kept sandbox dir:\s*(.+)", rc_early.stderr)
                self.assertIsNotNone(m_e)
                kept_e = Path(m_e.group(1).strip())
                try:
                    self.assertTrue((kept_e / "workspace" / "BG_STARTED").exists())
                    time.sleep(1.5)
                    self.assertFalse((kept_e / "workspace" / "BG_SURVIVED").exists())
                finally:
                    shutil.rmtree(kept_e, ignore_errors=True)

    def test_top5_hardening_invariants(self) -> None:
        import re
        from ghostspec import _fs

        # 1. Scrubber preserves credential-field context into nested arrays/objects and short non-empty fixture strings
        base_mt = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        for bad_fixture_input in (
            {"password": "abc123"},
            {"passwords": ["RealPass123!"]},
            {"api_keys": [{"val": "short1"}]},
        ):
            s_bad = copy.deepcopy(base_mt)
            s_bad["acceptance_fixtures"][0]["given_input"] = bad_fixture_input
            findings = scrubber.scrub_structured_json(s_bad)
            self.assertTrue(
                any(f["code"] == "STRUCTURED_SECRET_VALUE" and f["severity"] == "BLOCK" for f in findings),
                msg=f"Should block credential payload {bad_fixture_input!r}",
            )
            # Also verify publish-static CLI blocks it end-to-end
            with tempfile.TemporaryDirectory() as td:
                sp = Path(td) / "bad.ghostspec.json"
                sp.write_text(json.dumps(s_bad), encoding="utf-8")
                rc_pub = run_cli("publish-static", str(sp), "--out", str(Path(td) / "dist"))
                self.assertEqual(rc_pub.returncode, 1)
                self.assertFalse((Path(td) / "dist").exists())

        # 2. OSV ordinary advisories (ADVISORIES_FOUND) route to REVIEW_REQUIRED, never ALLOW_NAME_ONLY
        spec_pypi = copy.deepcopy(base_mt)
        spec_pypi["manifest"]["reference_packages"] = [{"ecosystem": "pypi", "name": "httpx", "reason": "http client"}]
        def fake_adv_http(url: str, data: dict | None = None, timeout: float = 8.0) -> tuple[int, object]:
            if url == "https://api.osv.dev/v1/query":
                return 200, {"vulns": [{"id": "GHSA-0000-1111-2222"}]}
            if url == "https://pypi.org/pypi/httpx/json":
                return 200, {"info": {"name": "httpx"}, "releases": {"0.1": [{"upload_time_iso_8601": "2019-01-01T00:00:00Z"}]}}
            return 404, None
        with mock.patch.object(validator, "http_json", side_effect=fake_adv_http):
            reps, _ = validator.verify_packages_online(spec_pypi)
        self.assertEqual(reps[0]["advisory_status"], "ADVISORIES_FOUND")
        self.assertEqual(reps[0]["policy_result"], "REVIEW_REQUIRED")

        # 3. Shared (world-writable) parent directory uses atomic no-clobber os.link even with force=True
        if os.name != "nt":
            with tempfile.TemporaryDirectory() as td:
                shared = Path(td) / "shared_dir"
                shared.mkdir()
                os.chmod(shared, 0o777)
                target = shared / "out.txt"
                _fs.write_atomic_file_nofollow(target, b"first", mode=0o600, force=True)
                self.assertEqual(target.read_bytes(), b"first")
                with self.assertRaises(ValueError):
                    _fs.write_atomic_file_nofollow(target, b"second", mode=0o600, force=True)
                self.assertEqual(target.read_bytes(), b"first")

        # 4. Grant Approval SHA-256 binds preview to launch and fails closed on drift
        if platform.system() in {"Darwin", "Linux"}:
            r_dry = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940), "--dry-run-grants",
                "--", sys.executable, "-c", "print('APPROVED_GRANT_OK')",
            )
            if r_dry.returncode == 0:
                m_sha = re.search(r"Grant Approval SHA:\s*([0-9a-f]{64})", r_dry.stdout)
                self.assertIsNotNone(m_sha, msg=r_dry.stdout)
                approved_sha = m_sha.group(1)
                # Empty --require-grant-sha256 '' MUST fail closed with exit 2 (never silently disable enforcement!)
                r_empty_grant = run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--require-grant-sha256", "",
                    "--dry-run-grants",
                )
                self.assertEqual(r_empty_grant.returncode, 2)
                # Mismatched approval digest fails closed with exit 2 BEFORE payload runs
                r_bad = run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--require-grant-sha256", "0" * 64,
                    "--", sys.executable, "-c", "print('MUST_NOT_RUN')",
                )
                self.assertEqual(r_bad.returncode, 2)
                self.assertNotIn("MUST_NOT_RUN", r_bad.stdout)
                # Changed answers with old approval digest also fails closed
                r_drift = run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--answers", '{"runtime_language": "TypeScript (Node)"}',
                    "--require-grant-sha256", approved_sha,
                    "--dry-run-grants",
                    "--", sys.executable, "-c", "print('APPROVED_GRANT_OK')",
                )
                self.assertEqual(r_drift.returncode, 2)
                # Matching approval digest succeeds cleanly on macOS
                if platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists():
                    r_ok = run_cli(
                        "run-sandboxed", str(EXAMPLE_MT940),
                        "--require-grant-sha256", approved_sha,
                        "--", sys.executable, "-c", "print('APPROVED_GRANT_OK')",
                    )
                    self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr + r_ok.stdout)
                    self.assertIn("APPROVED_GRANT_OK", r_ok.stdout)

        # 5. Seatbelt policy denies default + Homebrew/local state+config trees AND live macOS default-deny blocks /Users/Shared
        with tempfile.TemporaryDirectory() as td_sb:
            sb_txt = sandbox.generate_seatbelt_profile(Path(td_sb) / "ws", Path(td_sb) / "sc", [Path("/Users/alice")])
            self.assertIn("(deny default)", sb_txt)
            for denied_p in ("/opt/homebrew/etc", "/opt/homebrew/var", "/usr/local/etc", "/usr/local/var"):
                self.assertIn(f'(deny file-read* (subpath "{denied_p}"))', sb_txt)
        if platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists() and Path("/Users/Shared").is_dir():
            with tempfile.TemporaryDirectory(dir="/Users/Shared", prefix="ghostspec-shared-canary-") as td_sh:
                shared_secret = Path(td_sh) / "outside_secret.txt"
                shared_secret.write_text("OUTSIDE_DENY_DEFAULT_CANARY", encoding="utf-8")
                probe = (
                    "import pathlib, sys\n"
                    "try:\n"
                    f"  pathlib.Path({str(shared_secret)!r}).read_text()\n"
                    "  sys.exit(95)\n"
                    "except PermissionError:\n"
                    "  print('DARWIN_DEFAULT_DENY_READ_OK')\n"
                )
                r_dd = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", sys.executable, "-c", probe)
                self.assertEqual(r_dd.returncode, 0, msg=r_dd.stderr + r_dd.stdout)
                self.assertIn("DARWIN_DEFAULT_DENY_READ_OK", r_dd.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX sandbox staging / CA bundle allowlist checks")
    def test_stage_public_ca_bundle_allowlist_and_adversarial_rejections(self) -> None:
        import base64 as _b64
        import ssl as _ssl

        # Real ECDSA P-256 X.509 v3 CA certificate (CA:TRUE) accepted by OpenSSL
        real_ca_pem = (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIBbTCCARSgAwIBAgIUVVO7hLjR1o4lt6DCoBBG6sgnVNwwCgYIKoZIzj0EAwIw\n"
            "HDEaMBgGA1UEAwwRR2hvc3RzcGVjIFRlc3QgQ0EwIBcNMjYxMjA3MjIxOTMyWhgP\n"
            "MjEyNjExMTMyMjE5MzJaMBwxGjAYBgNVBAMMEUdob3N0c3BlYyBUZXN0IENBMFkw\n"
            "EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyWrFKfwBQa/jl4T9385lyB+MiUtLnyRk\n"
            "AmoO41/GJC5OGd46dc1TrkFidUUcEUHjwiJnMBQu6l63/+ySaeu7nKMyMDAwHQYD\n"
            "VR0OBBYEFNFX/sUaZzN2EOXVpgRroLvJSQ1aMA8GA1UdEwEB/wQFMAMBAf8wCgYI\n"
            "KoZIzj0EAwIDRwAwRAIgOIBUg81lsBu8b+YW0sBeqMCnUO2PsayAqO+uAya4tusC\n"
            "IBOOFSQ5HAPfIYMtalmDzu3Y4Vt977R+Q31B+I+jjCZt\n"
            "-----END CERTIFICATE-----\n"
        )
        # Real ECDSA P-256 X.509 v3 non-CA leaf certificate (CA:FALSE) — must be rejected
        real_leaf_pem = (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIBbzCCARWgAwIBAgIUPsgAI7yX+qz5XKDBCAD1ROc5QmwwCgYIKoZIzj0EAwIw\n"
            "HjEcMBoGA1UEAwwTR2hvc3RzcGVjIFRlc3QgTEVBRjAgFw0yNjEyMDcyMjE5MzJa\n"
            "GA8yMTI2MTExMzIyMTkzMlowHjEcMBoGA1UEAwwTR2hvc3RzcGVjIFRlc3QgTEVB\n"
            "RjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJybk7WgEFy0gVBmkyUs6VZ2yVxu\n"
            "YgeldK5+Dw+dFOcmq7+kaRHM+6PjFWz9ubYC936mn+PuERJBzbBqUEWavCejLzAt\n"
            "MB0GA1UdDgQWBBRB+Q7UHinraLSlN9OI/yjmUE1ITTAMBgNVHRMBAf8EAjAAMAoG\n"
            "CCqGSM49BAMCA0gAMEUCIBQwmJjkocgppmLNWs8DQFKp2wjmuMveR5ik9DZs7YWR\n"
            "AiEAlscXi5oHsPUz0ZeHJgn1d2SKiIc46wFMr0C8sMm5TCg=\n"
            "-----END CERTIFICATE-----\n"
        )
        # Toy 3-tag DER SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING } — NOT a real X.509 cert (must be rejected)
        toy_body = bytes([0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x03, 0x00, 0xAB, 0xCD])
        toy_der = bytes([0x30, len(toy_body)]) + toy_body
        toy_cert_pem = f"-----BEGIN CERTIFICATE-----\n{_b64.b64encode(toy_der).decode('ascii')}\n-----END CERTIFICATE-----\n"

        # Mozilla-style certifi/cacert.pem with comments (including an adversarial cleartext secret in a comment)
        mozilla_bundle = (
            "# Issuer: CN=Ghostspec Test CA\n"
            "# API_KEY=must_never_enter_sandbox_12345\n"
            + real_ca_pem
        )

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Clean certifi/cacert.pem stages cleanly; comments are stripped and staged bytes load in OpenSSL
            deps = td_p / "deps"
            (deps / "certifi").mkdir(parents=True)
            ca_p = deps / "certifi" / "cacert.pem"
            ca_p.write_text(mozilla_bundle, encoding="utf-8")
            os.chmod(ca_p, 0o755)

            dry = sandbox._validate_and_optionally_stage([f"{deps}:deps"], None)
            self.assertEqual(len(dry), 1)
            ws = td_p / "ws"
            ws.mkdir()
            live = sandbox._validate_and_optionally_stage([f"{deps}:deps"], ws)
            self.assertEqual(dry, live)
            staged_ca = ws / "deps" / "certifi" / "cacert.pem"
            staged_text = staged_ca.read_text(encoding="ascii")
            self.assertEqual(staged_text, real_ca_pem)
            self.assertNotIn("must_never_enter_sandbox_12345", staged_text)
            self.assertNotIn("#", staged_text)
            self.assertEqual(staged_ca.stat().st_mode & 0o777, 0o600)
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(staged_ca))
            self.assertEqual(ctx.cert_store_stats()["x509_ca"], 1)

            # Direct file staging of certifi/cacert.pem also works cleanly (both absolute and relative from inside certifi/)
            ws_single = td_p / "ws_single"
            ws_single.mkdir()
            sandbox._validate_and_optionally_stage([f"{ca_p}:cacert.pem"], ws_single)
            self.assertEqual((ws_single / "cacert.pem").read_text(encoding="ascii"), real_ca_pem)

            orig_cwd = os.getcwd()
            try:
                os.chdir(ca_p.parent)
                ws_rel = td_p / "ws_rel"
                ws_rel.mkdir()
                sandbox._validate_and_optionally_stage(["cacert.pem:cacert.pem"], ws_rel)
                self.assertEqual((ws_rel / "cacert.pem").read_text(encoding="ascii"), real_ca_pem)
            finally:
                os.chdir(orig_cwd)

            # Validated certifi/cacert.pem STILL cannot be staged to other sensitive destination filenames
            for bad_ca_dest in (".env", "server.pem", "id_rsa.key", ".mcp.json"):
                with self.subTest(bad_ca_dest=bad_ca_dest), self.assertRaises(ValueError):
                    sandbox._validate_and_optionally_stage([f"{ca_p}:{bad_ca_dest}"], None)

            # 2. Non-allowlisted .pem names, non-certifi dirs, uppercase CACERT.PEM, and sensitive dest renames MUST fail
            for bad_name in ("server.pem", "privkey.pem", "cert.pem", "id_rsa.pem", "CACERT.PEM"):
                other_pem = td_p / "certifi_bad" / bad_name
                other_pem.parent.mkdir(exist_ok=True)
                other_pem.write_text(real_ca_pem, encoding="utf-8")
                with self.subTest(bad_name=bad_name), self.assertRaises(ValueError):
                    sandbox._validate_and_optionally_stage([f"{other_pem}:cacert.pem"], None)

            outside_dir = td_p / "not_certifi"
            outside_dir.mkdir()
            (outside_dir / "cacert.pem").write_text(real_ca_pem, encoding="utf-8")
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{outside_dir}:deps"], None)

            upper_dir = td_p / "upper_case"
            (upper_dir / "certifi").mkdir(parents=True)
            (upper_dir / "certifi" / "CACERT.PEM").write_text(real_ca_pem, encoding="utf-8")
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{upper_dir}:deps"], None)

            plain_src = td_p / "plain.txt"
            plain_src.write_text("arbitrary non-cert bytes\n", encoding="utf-8")
            for bad_dest in ("cacert.pem", "server.pem", ".env", ".mcp.json"):
                with self.subTest(bad_dest=bad_dest), self.assertRaises(ValueError):
                    sandbox._validate_and_optionally_stage([f"{plain_src}:{bad_dest}"], None)

            # 3. Adversarial certifi/cacert.pem payloads MUST fail in BOTH dry-run AND live staging
            pkcs8_der = bytes([0x30, 0x09, 0x02, 0x01, 0x00, 0x30, 0x00, 0x04, 0x02, 0xAA, 0xBB])
            pkcs8_disguised = f"-----BEGIN CERTIFICATE-----\n{_b64.b64encode(pkcs8_der).decode('ascii')}\n-----END CERTIFICATE-----\n"
            real_ca_der = _b64.b64decode("".join(real_ca_pem.splitlines()[1:-1]))
            trailing_smuggle = f"-----BEGIN CERTIFICATE-----\n{_b64.b64encode(real_ca_der + b'SECRET').decode('ascii')}\n-----END CERTIFICATE-----\n"

            bad_payloads: list[tuple[str, bytes]] = [
                ("empty", b""),
                ("comments_only", b"# just a comment\n"),
                ("toy_fake_der", toy_cert_pem.encode("utf-8")),
                ("non_ca_leaf_cert", real_leaf_pem.encode("utf-8")),
                ("binary_nul", real_ca_pem.encode("utf-8") + b"\x00"),
                ("non_utf8", b"\xff\xfe" + real_ca_pem.encode("utf-8")),
                ("lone_cr", (real_ca_pem + "# bad\rcomment\n").encode("utf-8")),
                ("c1_control_u0080", (real_ca_pem + "# bad\u0080comment\n").encode("utf-8")),
                ("private_key_only", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
                ("mixed_rsa_key", (real_ca_pem + "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n").encode("utf-8")),
                ("mixed_encrypted_key", (real_ca_pem + "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n").encode("utf-8")),
                ("mixed_openssh_key", (real_ca_pem + "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n").encode("utf-8")),
                ("mixed_pgp_key", (real_ca_pem + "-----BEGIN PGP PRIVATE KEY BLOCK-----\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n").encode("utf-8")),
                ("mixed_ec_params", (real_ca_pem + "-----BEGIN EC PARAMETERS-----\nAAAA\n-----END EC PARAMETERS-----\n").encode("utf-8")),
                ("comment_smuggled_marker", ("# -----BEGIN PRIVATE KEY-----\n" + real_ca_pem).encode("utf-8")),
                ("pkcs8_disguised_as_cert", pkcs8_disguised.encode("utf-8")),
                ("trailing_der_smuggle", trailing_smuggle.encode("utf-8")),
                ("unclosed_cert", b"-----BEGIN CERTIFICATE-----\n" + _b64.b64encode(real_ca_der) + b"\n"),
                ("bad_base64", b"-----BEGIN CERTIFICATE-----\n!!!not_base64!!!\n-----END CERTIFICATE-----\n"),
                ("extra_text_outside", ("secret_token=abc\n" + real_ca_pem).encode("utf-8")),
            ]
            for label, payload in bad_payloads:
                adv_dir = td_p / f"adv_{label}"
                (adv_dir / "certifi").mkdir(parents=True)
                (adv_dir / "certifi" / "cacert.pem").write_bytes(payload)
                with self.subTest(case=label, mode="dry_run"), self.assertRaises(ValueError):
                    sandbox._validate_and_optionally_stage([f"{adv_dir}:deps"], None)
                adv_ws = td_p / f"ws_adv_{label}"
                adv_ws.mkdir()
                with self.subTest(case=label, mode="live"), self.assertRaises(ValueError):
                    sandbox._validate_and_optionally_stage([f"{adv_dir}:deps"], adv_ws)
                self.assertFalse((adv_ws / "deps" / "certifi" / "cacert.pem").exists())

            # 4. Oversized cacert.pem rejected both via fstat pre-check AND read-time growth beyond initial fstat
            with mock.patch.object(sandbox, "MAX_CA_BUNDLE_BYTES", 64):
                with self.assertRaisesRegex(ValueError, "oversized CA bundle"):
                    sandbox._validate_and_optionally_stage([f"{deps}:deps"], None)

            small_growth = td_p / "grow_ca"
            (small_growth / "certifi").mkdir(parents=True)
            (small_growth / "certifi" / "cacert.pem").write_bytes(b"tiny")
            with mock.patch.object(sandbox, "MAX_CA_BUNDLE_BYTES", 16), \
                 mock.patch.object(os, "read", side_effect=[b"x" * 10, b"y" * 10, b""]):
                with self.assertRaisesRegex(ValueError, "oversized CA bundle"):
                    sandbox._validate_and_optionally_stage([f"{small_growth}:deps"], None)

            # 5. Symlinked and hard-linked certifi/cacert.pem rejected
            sym_dir = td_p / "sym_ca"
            (sym_dir / "certifi").mkdir(parents=True)
            (sym_dir / "certifi" / "cacert.pem").symlink_to(ca_p)
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{sym_dir}:deps"], None)

            hl_dir = td_p / "hl_ca"
            (hl_dir / "certifi").mkdir(parents=True)
            os.link(ca_p, hl_dir / "certifi" / "cacert.pem")
            with self.assertRaises(ValueError):
                sandbox._validate_and_optionally_stage([f"{hl_dir}:deps"], None)

    @unittest.skipIf(os.name == "nt", "macOS Seatbelt PATH resolution checks")
    def test_macos_seatbelt_resolves_bare_python3_without_reordering_path(self) -> None:
        # System directories MUST stay first in PATH (never let Homebrew shadow /usr/bin tools)
        env_mac = sandbox._default_sandbox_env("macos_seatbelt", "/tmp/sc")
        self.assertEqual(env_mac["PATH"], "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
        self.assertEqual(env_mac["HOME"], "/tmp/sc")
        env_linux = sandbox._default_sandbox_env("linux_bwrap", "/tmp/sc")
        self.assertEqual(env_linux["PATH"], "/usr/bin:/bin")

        # Non-python3 commands and explicit paths are left untouched
        self.assertEqual(sandbox._resolve_macos_python3_command(["sh", "-c", "true"]), ["sh", "-c", "true"])
        self.assertEqual(sandbox._resolve_macos_python3_command(["/usr/bin/python3", "-V"]), ["/usr/bin/python3", "-V"])

        # Invoking python outside Seatbelt-allowed roots (e.g. $HOME or /opt/homebrew/etc) is NOT substituted
        self.assertEqual(
            sandbox._resolve_macos_python3_command(["python3", "-V"], current_python="/Users/alice/bin/python3"),
            ["python3", "-V"],
        )
        self.assertEqual(
            sandbox._resolve_macos_python3_command(["python3", "-V"], current_python="/opt/homebrew/etc/python3"),
            ["python3", "-V"],
        )
        self.assertEqual(
            sandbox._resolve_macos_python3_command(["python3", "-V"], current_python="/usr/bin/python3"),
            ["python3", "-V"],
        )

        # Live macOS Seatbelt proof: bare `python3` avoids Apple's /usr/bin/python3 xcrun shim (exit 69)
        if platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists():
            resolved_cur = os.path.realpath(sys.executable)
            if resolved_cur.startswith(sandbox._MACOS_PYTHON_ALLOWED_PREFIXES) and not resolved_cur.startswith(sandbox._MACOS_PYTHON_DENIED_PREFIXES):
                self.assertEqual(
                    sandbox._resolve_macos_python3_command(["python3", "-c", "pass"]),
                    [resolved_cur, "-c", "pass"],
                )
                r_py = run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--", "python3", "-c", "print('BARE_PYTHON3_SEATBELT_OK')",
                )
                self.assertEqual(r_py.returncode, 0, msg=r_py.stderr + r_py.stdout)
                self.assertIn("BARE_PYTHON3_SEATBELT_OK", r_py.stdout)


if __name__ == "__main__":
    unittest.main()
