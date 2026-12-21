"""Regression tests for v0.2.1 security hardening, Decimal exactness, unified limits, and walkthrough."""

from __future__ import annotations

import copy
import io
import json
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ghostspec import cli, fetch, sandbox, scrubber, validator, verify  # noqa: E402

EXAMPLE_API = ROOT / "examples" / "stateful-review-api.ghostspec.json"
EXAMPLE_MT940 = ROOT / "examples" / "amex-to-mt940.ghostspec.json"
WALKTHROUGH_DIR = ROOT / "examples" / "quickstart-walkthrough"
WALKTHROUGH_SPEC = WALKTHROUGH_DIR / "csv-totals.ghostspec.json"


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run(
        [sys.executable, "-m", "ghostspec.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(cwd) if cwd else None,
        check=False,
    )


class TestV021Hardening(unittest.TestCase):
    @unittest.skipUnless(
        platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists(),
        "Live macOS Seatbelt enforcement tests",
    )
    def test_macos_seatbelt_deny_default_blocks_pbpaste_signal_tty_brief_and_reaps_orphans(self) -> None:
        # 1. pbpaste / com.apple.pasteboard is denied under (deny default)
        pb_probe = (
            "import subprocess, sys\n"
            "r = subprocess.run(['/usr/bin/pbpaste'], capture_output=True, text=True)\n"
            "print(f'PB_RC={r.returncode} PB_LEN={len(r.stdout)}')\n"
            "sys.exit(0 if r.returncode != 0 and r.stdout == '' else 91)\n"
        )
        r_pb = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", "python3", "-c", pb_probe)
        self.assertEqual(r_pb.returncode, 0, msg=r_pb.stderr + r_pb.stdout)
        self.assertIn("PB_LEN=0", r_pb.stdout)

        # 2. Signaling an outside host process fails with EPERM (target same-sandbox only)
        outside = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
        try:
            sig_probe = (
                "import os, signal, sys\n"
                f"pid = {outside.pid}\n"
                "for sig in (0, signal.SIGTERM, signal.SIGKILL):\n"
                "    try:\n"
                "        os.kill(pid, sig)\n"
                "        sys.exit(92)\n"
                "    except PermissionError:\n"
                "        pass\n"
                "print('SIGNAL_BLOCKED_OK')\n"
            )
            r_sig = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", "python3", "-c", sig_probe)
            self.assertEqual(r_sig.returncode, 0, msg=r_sig.stderr + r_sig.stdout)
            self.assertIn("SIGNAL_BLOCKED_OK", r_sig.stdout)
            self.assertIsNone(outside.poll(), "Outside process must still be alive")
        finally:
            outside.terminate()
            try:
                outside.wait(timeout=3)
            except subprocess.TimeoutExpired:
                outside.kill()
                outside.wait(timeout=3)

        # 3. /dev/tty and /dev/ttys* cannot be opened inside Seatbelt
        tty_probe = (
            "import glob, os, sys\n"
            "targets = ['/dev/tty'] + sorted(glob.glob('/dev/ttys*'))[:5]\n"
            "for p in targets:\n"
            "    try:\n"
            "        fd = os.open(p, os.O_RDONLY)\n"
            "        os.close(fd)\n"
            "        sys.exit(93)\n"
            "    except (PermissionError, OSError):\n"
            "        pass\n"
            "print('TTY_BLOCKED_OK')\n"
        )
        r_tty = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", "python3", "-c", tty_probe)
        self.assertEqual(r_tty.returncode, 0, msg=r_tty.stderr + r_tty.stdout)
        self.assertIn("TTY_BLOCKED_OK", r_tty.stdout)

        # 4. workspace/behavioral_brief.json inside sandbox has answer keys redacted
        brief_probe = (
            "import json, pathlib, sys\n"
            "b = json.loads(pathlib.Path('behavioral_brief.json').read_text('utf-8'))\n"
            "assert b.get('answer_key_redacted') is True, b.keys()\n"
            "for fx in b.get('acceptance_fixtures', []):\n"
            "    assert 'expected_output' not in fx, fx\n"
            "    assert 'must_not_happen' not in fx, fx\n"
            "    for st in fx.get('steps', []):\n"
            "        assert 'expect' not in st, st\n"
            "print('BRIEF_REDACTED_OK')\n"
        )
        r_brief = run_cli("run-sandboxed", str(EXAMPLE_API), "--", "python3", "-c", brief_probe)
        self.assertEqual(r_brief.returncode, 0, msg=r_brief.stderr + r_brief.stdout)
        self.assertIn("BRIEF_REDACTED_OK", r_brief.stdout)

        # 5. Double-forked setsid() orphan daemon (chdir('/')) is reaped when run-sandboxed exits
        orphan_probe = (
            "import os, pathlib, sys, time\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    os.setsid()\n"
            "    pid2 = os.fork()\n"
            "    if pid2 == 0:\n"
            "        pathlib.Path('orphan.pid').write_text(str(os.getpid()), encoding='utf-8')\n"
            "        os.chdir('/')\n"
            "        time.sleep(30)\n"
            "        os._exit(0)\n"
            "    os._exit(0)\n"
            "for _ in range(50):\n"
            "    if pathlib.Path('orphan.pid').exists():\n"
            "        print('ORPHAN_PID=' + pathlib.Path('orphan.pid').read_text('utf-8').strip())\n"
            "        sys.exit(0)\n"
            "    time.sleep(0.05)\n"
            "sys.exit(94)\n"
        )
        r_orph = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--", "python3", "-c", orphan_probe)
        self.assertEqual(r_orph.returncode, 0, msg=r_orph.stderr + r_orph.stdout)
        m_pid = re.search(r"ORPHAN_PID=(\d+)", r_orph.stdout)
        self.assertIsNotNone(m_pid, msg=r_orph.stdout)
        orphan_pid = int(m_pid.group(1))
        # Give OS a tiny moment if SIGKILL just landed, then assert dead
        alive = True
        for _ in range(10):
            try:
                os.kill(orphan_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        if alive:
            try:
                os.kill(orphan_pid, signal.SIGKILL)
            except OSError:
                pass
        self.assertFalse(alive, f"setsid() orphan pid {orphan_pid} survived run-sandboxed exit!")

    def test_macos_survivor_selector_never_targets_unrelated_host_processes(self) -> None:
        """P1.2: Unrelated host editors referencing workspace in argv/lsof must NEVER be signaled."""
        run_id = "0123456789abcdef0123456789abcdef"
        ws_path = "/var/folders/tmp/ghostspec-run-demo-xyz/workspace/app.py"
        argv_rows = [
            # Unrelated editor with workspace path in argv
            (90123, 1, 90123, f"/usr/bin/vim {ws_path}"),
            # Unrelated process that even mentions run_id in argv ONLY (not env!)
            (90124, 1, 90124, f"/bin/echo GHOSTSPEC_SANDBOX_RUN_ID={run_id}"),
            # Verified sandbox descendant via ppid/pgid tree
            (90200, 90199, 90199, "/opt/homebrew/bin/python3 worker.py"),
            # Verified setsid() double-forked orphan carrying exact per-run env token
            (90201, 1, 90201, "/opt/homebrew/bin/python3 orphan.py"),
            # Unrelated process with DIFFERENT run_id in env
            (90202, 1, 90202, "/opt/homebrew/bin/python3 other.py"),
        ]
        env_rows = {
            90123: f"/usr/bin/vim {ws_path} HOME=/Users/alice PATH=/usr/bin",
            90124: f"/bin/echo GHOSTSPEC_SANDBOX_RUN_ID={run_id} HOME=/Users/alice",
            90200: "/opt/homebrew/bin/python3 worker.py PATH=/usr/bin",
            90201: f"/opt/homebrew/bin/python3 orphan.py HOME=/tmp/sc GHOSTSPEC_SANDBOX_RUN_ID={run_id}",
            90202: "/opt/homebrew/bin/python3 other.py GHOSTSPEC_SANDBOX_RUN_ID=ffffffffffffffffffffffffffffffff",
        }
        selected = sandbox._select_macos_sandbox_survivors(
            argv_rows, env_rows, run_id=run_id, exclude_pids={os.getpid()}, root_pid=90199
        )
        self.assertEqual(selected, {90200, 90201})
        self.assertNotIn(90123, selected)
        self.assertNotIn(90124, selected)
        self.assertNotIn(90202, selected)

        # Diagnostic lsof warning NEVER calls os.kill on unverified holder PIDs
        err = io.StringIO()
        fake_lsof = subprocess.CompletedProcess(["/usr/sbin/lsof"], 0, stdout="90123\n", stderr="")
        with (
            mock.patch.object(sandbox.Path, "exists", return_value=True),
            mock.patch.object(sandbox.subprocess, "run", return_value=fake_lsof),
            mock.patch.object(sandbox.os, "kill") as mock_kill,
            redirect_stderr(err),
        ):
            sandbox._warn_unverified_macos_dir_holders(Path("/tmp"), exclude_pids={os.getpid()})
        mock_kill.assert_not_called()
        self.assertIn("90123", err.getvalue())
        self.assertIn("skipping signal", err.getvalue())

    @unittest.skipIf(os.name == "nt", "POSIX sandbox staging & Grant Approval SHA binding")
    def test_grant_approval_sha_binds_command_timeout_and_staged_file_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            staged = td_p / "runner.py"
            staged.write_text("print('v1')\n", encoding="utf-8")

            r_dry = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", f"{staged}:runner.py",
                "--timeout", "30",
                "--dry-run-grants",
                "--", "python3", "runner.py",
            )
            self.assertEqual(r_dry.returncode, 0, msg=r_dry.stderr + r_dry.stdout)
            m = re.search(r"Grant Approval SHA:\s*([0-9a-f]{64})", r_dry.stdout)
            self.assertIsNotNone(m, msg=r_dry.stdout)
            sha = m.group(1)
            # P2.4: On macOS, preview displays and binds the resolved interpreter path
            if platform.system() == "Darwin":
                resolved_py = sandbox._resolve_macos_python3_command(["python3", "runner.py"])[0]
                self.assertIn(resolved_py, r_dry.stdout)

            # Matching everything passes dry-run
            r_same = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", f"{staged}:runner.py",
                "--timeout", "30",
                "--require-grant-sha256", sha,
                "--dry-run-grants",
                "--", "python3", "runner.py",
            )
            self.assertEqual(r_same.returncode, 0, msg=r_same.stderr + r_same.stdout)

            # Live macOS run with previewed Grant Approval SHA passes and prints identical Command
            if platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists():
                r_live = run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--stage", f"{staged}:runner.py",
                    "--timeout", "30",
                    "--require-grant-sha256", sha,
                    "--", "python3", "runner.py",
                )
                self.assertEqual(r_live.returncode, 0, msg=r_live.stderr + r_live.stdout)
                self.assertIn("v1", r_live.stdout)
                self.assertIn(f"Grant Approval SHA: {sha}", r_live.stderr)

            # Mutating staged file bytes MUST fail closed
            staged.write_text("print('v2-tampered')\n", encoding="utf-8")
            r_mod_file = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", f"{staged}:runner.py",
                "--timeout", "30",
                "--require-grant-sha256", sha,
                "--dry-run-grants",
                "--", "python3", "runner.py",
            )
            self.assertEqual(r_mod_file.returncode, 2)
            staged.write_text("print('v1')\n", encoding="utf-8")

            # Mutating timeout MUST fail closed
            r_mod_to = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", f"{staged}:runner.py",
                "--timeout", "31",
                "--require-grant-sha256", sha,
                "--dry-run-grants",
                "--", "python3", "runner.py",
            )
            self.assertEqual(r_mod_to.returncode, 2)

            # Mutating command argv MUST fail closed
            r_mod_cmd = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", f"{staged}:runner.py",
                "--timeout", "30",
                "--require-grant-sha256", sha,
                "--dry-run-grants",
                "--", "python3", "runner.py", "--extra",
            )
            self.assertEqual(r_mod_cmd.returncode, 2)

    def test_decimal_exactness_in_verify_fmt_and_exponent_dos_rejection(self) -> None:
        # 100000000000000.001 and 100000000000000.002 collide in IEEE-754 float64,
        # but exact Decimal must distinguish them and preserve them bit-for-bit in `fmt`.
        self.assertEqual(float("100000000000000.001"), float("100000000000000.002"))

        spec = json.loads(EXAMPLE_API.read_text(encoding="utf-8"))
        spec["schema_version"] = "0.2"
        f1 = spec["acceptance_fixtures"][0]
        f3 = spec["acceptance_fixtures"][2]
        f1["steps"][0]["input"] = {"amount": Decimal("100000000000000.001")}
        f1["steps"][0]["expect"] = [
            {"at": ["status"], "equals": 200},
            {"at": ["body", "total"], "equals": Decimal("100000000000000.001")},
        ]
        f1["must_not_happen"] = [{"step": 1, "parent": ["body"], "forbidden_key": "rawToken"}]
        f3.pop("applies_when", None)
        spec["acceptance_fixtures"] = [f1, f3]

        raw_spec = validator.dumps_json_exact(spec, indent=2) + "\n"
        self.assertIn("100000000000000.001", raw_spec)
        self.assertNotIn('"100000000000000.001"', raw_spec)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sp = td_p / "dec.ghostspec.json"
            sp.write_text(raw_spec, encoding="utf-8")

            # validate + fmt preserve exact Decimal token
            val = validator.validate_file_full(str(sp))
            self.assertEqual(val["status"], "PASS", val["findings"])
            fmt_out = td_p / "dec.min.json"
            r_fmt = run_cli("fmt", str(sp), "--minify", "-o", str(fmt_out))
            self.assertEqual(r_fmt.returncode, 0, msg=r_fmt.stderr)
            self.assertIn("100000000000000.001", fmt_out.read_text(encoding="utf-8"))

            # Exact Decimal trace PASSES
            tr_ok = td_p / "trace_ok.json"
            trace_ok = {
                "trace_version": "0.2",
                "spec_id": spec["id"],
                "spec_sha256": val["sha256"],
                "adapter": "decimal-test/1.0",
                "cases": {
                    f1["id"]: {
                        "steps": [{
                            "op": f1["steps"][0]["op"],
                            "input": {"amount": Decimal("100000000000000.001")},
                            "response": {"status": 200, "body": {"total": Decimal("100000000000000.001")}},
                        }]
                    },
                    f3["id"]: {"actual_output": f3["expected_output"]},
                },
            }
            tr_ok.write_text(validator.dumps_json_exact(trace_ok), encoding="utf-8")
            rec_ok = verify.verify_trace_file(str(sp), str(tr_ok))
            self.assertEqual(rec_ok["status"], "PASS", rec_ok)

            # Differing by 0.001 at 1e14 MUST FAIL (would falsely pass under float64!)
            tr_bad = td_p / "trace_bad.json"
            trace_bad = copy.deepcopy(trace_ok)
            trace_bad["cases"][f1["id"]]["steps"][0]["response"]["body"]["total"] = Decimal("100000000000000.002")
            tr_bad.write_text(validator.dumps_json_exact(trace_bad), encoding="utf-8")
            rec_bad = verify.verify_trace_file(str(sp), str(tr_bad))
            self.assertEqual(rec_bad["status"], "FAIL", rec_bad)

        # P1.1: >28 significant digits must NEVER round silently across exact_json, subset_json, unordered_json, or sequence!
        d1 = Decimal("1.0000000000000000000000000001")
        d1_trailing = Decimal("1.00000000000000000000000000010")
        d2 = Decimal("1.0000000000000000000000000002")
        self.assertTrue(verify._strict_equal(d1, d1_trailing, numeric_equiv=True))
        self.assertTrue(verify._strict_equal(3, Decimal("3.0"), numeric_equiv=True))
        self.assertFalse(verify._strict_equal(d1, d2, numeric_equiv=True))
        self.assertFalse(verify._subset_match({"v": d1}, {"v": d2, "extra": 1}, numeric_equiv=True))
        self.assertTrue(verify._subset_match({"v": d1}, {"v": d1_trailing, "extra": 1}, numeric_equiv=True))
        self.assertFalse(verify._unordered_match([d1, Decimal("2")], [Decimal("2"), d2], numeric_equiv=True))
        self.assertTrue(verify._unordered_match([d1, Decimal("2")], [Decimal("2.0"), d1_trailing], numeric_equiv=True))

        # End-to-end verify_trace_file across exact_json, subset_json, unordered_json, and sequence with >28-digit Decimals
        with tempfile.TemporaryDirectory() as td2:
            td2_p = Path(td2)
            sp2 = copy.deepcopy(spec)
            f_seq = copy.deepcopy(f1)
            f_seq["id"] = "F-1"
            f_seq["steps"][0]["input"] = {"amount": d1}
            f_seq["steps"][0]["expect"] = [{"at": ["body", "total"], "equals": d1}]
            f_exact = {
                "id": "F-2", "scenario": "29-digit exact_json", "operation": "create_document", "evidence": "contract_derived",
                "given_input": {"v": d1}, "expected_output": {"total": d1}, "comparison": "exact_json", "must_not_happen": ["Rounds"],
            }
            f_sub = {
                "id": "F-3", "scenario": "29-digit subset_json", "operation": "create_document", "evidence": "contract_derived",
                "given_input": {"v": d1}, "expected_output": {"total": d1}, "comparison": "subset_json", "must_not_happen": ["Rounds"],
            }
            f_un = {
                "id": "F-4", "scenario": "29-digit unordered_json", "operation": "create_document", "evidence": "contract_derived",
                "given_input": {"v": d1}, "expected_output": {"items": [d1, Decimal("2")]}, "comparison": "unordered_json", "must_not_happen": ["Rounds"],
            }
            sp2["acceptance_fixtures"] = [f_seq, f_exact, f_sub, f_un]
            sp2_path = td2_p / "prec29.ghostspec.json"
            sp2_path.write_text(validator.dumps_json_exact(sp2, indent=2) + "\n", encoding="utf-8")
            val2 = validator.validate_file_full(str(sp2_path))
            self.assertEqual(val2["status"], "PASS", val2["findings"])

            tr2_ok = td2_p / "tr2_ok.json"
            base_cases2 = {
                "F-1": {"steps": [{"op": f_seq["steps"][0]["op"], "input": {"amount": d1_trailing}, "response": {"body": {"total": d1_trailing}}}]},
                "F-2": {"actual_output": {"total": d1_trailing}},
                "F-3": {"actual_output": {"total": d1_trailing, "extra": "ok"}},
                "F-4": {"actual_output": {"items": [Decimal("2.0"), d1_trailing]}},
            }
            tr2_ok.write_text(validator.dumps_json_exact({
                "trace_version": "0.2", "spec_id": sp2["id"], "spec_sha256": val2["sha256"],
                "adapter": "prec29-test/1.0", "cases": base_cases2,
            }), encoding="utf-8")
            self.assertEqual(verify.verify_trace_file(str(sp2_path), str(tr2_ok))["status"], "PASS")

            # Mutating ANY of the 4 fixture modes from ...0001 to ...0002 MUST FAIL
            for fid_mut, mut_case in (
                ("F-1", {"steps": [{"op": f_seq["steps"][0]["op"], "input": {"amount": d1}, "response": {"body": {"total": d2}}}]}),
                ("F-2", {"actual_output": {"total": d2}}),
                ("F-3", {"actual_output": {"total": d2, "extra": "ok"}}),
                ("F-4", {"actual_output": {"items": [Decimal("2"), d2]}}),
            ):
                bad_cases2 = copy.deepcopy(base_cases2)
                bad_cases2[fid_mut] = mut_case
                tr2_bad = td2_p / f"tr2_bad_{fid_mut}.json"
                tr2_bad.write_text(validator.dumps_json_exact({
                    "trace_version": "0.2", "spec_id": sp2["id"], "spec_sha256": val2["sha256"],
                    "adapter": "prec29-test/1.0", "cases": bad_cases2,
                }), encoding="utf-8")
                rec_m = verify.verify_trace_file(str(sp2_path), str(tr2_bad))
                self.assertEqual(rec_m["status"], "FAIL", msg=f"{fid_mut} must fail on 29th-digit mismatch: {rec_m}")

        # P2.1: Small negative finite exponents (1e-309) PASS; huge positive (1e309) & extreme negative DoS (1e-1000000) FAIL
        parsed_small = validator.load_json_strict('{"x": 1e-309}')
        self.assertEqual(parsed_small["x"], Decimal("1e-309"))
        with self.assertRaises(ValueError):
            validator.load_json_strict('{"x": 1e99999}')
        with self.assertRaises(ValueError):
            validator.load_json_strict('{"x": 1e309}')
        with self.assertRaises(ValueError):
            validator.load_json_strict('{"x": 1e-1000000}')

    def test_trace_v1_schema_parity_rejections(self) -> None:
        """P2.2: verify rejects unknown top-level keys, dual actual_output+steps cases, and observed_calls: null."""
        spec_mt = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        val = validator.validate_file_full(str(EXAMPLE_MT940))
        base_cases = {fx["id"]: {"actual_output": fx["expected_output"]} for fx in spec_mt["acceptance_fixtures"]}
        base_trace = {
            "trace_version": "0.1",
            "spec_id": spec_mt["id"],
            "spec_sha256": val["sha256"],
            "adapter": "parity-test/1.0",
            "cases": base_cases,
        }
        with tempfile.TemporaryDirectory() as td:
            tr = Path(td) / "trace.json"

            # 1. Unknown top-level key rejected
            bad_top = copy.deepcopy(base_trace)
            bad_top["unexpected_field"] = "nope"
            tr.write_text(json.dumps(bad_top), encoding="utf-8")
            rec = verify.verify_trace_file(str(EXAMPLE_MT940), str(tr))
            self.assertEqual(rec["status"], "FAIL")
            self.assertIn("unsupported top-level", rec.get("error", ""))

            # 2. Case containing BOTH actual_output and steps rejected
            bad_dual = copy.deepcopy(base_trace)
            bad_dual["cases"]["F-1"]["steps"] = [{"op": "convert", "input": {}, "response": {}}]
            tr.write_text(json.dumps(bad_dual), encoding="utf-8")
            rec2 = verify.verify_trace_file(str(EXAMPLE_MT940), str(tr))
            self.assertEqual(rec2["status"], "FAIL")
            self.assertIn("both 'actual_output' and 'steps'", rec2.get("error", ""))

            # 3. observed_calls: null rejected
            bad_obs = copy.deepcopy(base_trace)
            bad_obs["cases"]["F-1"]["observed_calls"] = None
            tr.write_text(json.dumps(bad_obs), encoding="utf-8")
            rec3 = verify.verify_trace_file(str(EXAMPLE_MT940), str(tr))
            self.assertEqual(rec3["status"], "FAIL")
            self.assertIn("observed_calls", rec3.get("error", ""))

    def test_unified_validator_and_verifier_collection_limits(self) -> None:
        # 1. Sequence input arrays: 64, 65, 128 PASS both validate & verify; 129 FAILS both
        base_seq = json.loads(EXAMPLE_API.read_text(encoding="utf-8"))
        f1 = base_seq["acceptance_fixtures"][0]
        f3 = base_seq["acceptance_fixtures"][2]
        f3.pop("applies_when", None)
        f1["must_not_happen"] = [{"step": 1, "at": ["status"], "differs_from": 500}]

        for length in (64, 65, 128, 129):
            sp_obj = copy.deepcopy(base_seq)
            f1_c = copy.deepcopy(f1)
            f1_c["steps"][0]["input"] = {"items": list(range(length))}
            sp_obj["acceptance_fixtures"] = [f1_c, copy.deepcopy(f3)]
            raw = json.dumps(sp_obj).encode("utf-8")
            val = validator.validate_bytes_full(raw)
            expected = "PASS" if length <= 128 else "FAIL"
            self.assertEqual(val["status"], expected, msg=f"validate seq input len={length}: {val['findings']}")
            if length <= 128:
                with tempfile.TemporaryDirectory() as td:
                    sp = Path(td) / "s.json"
                    tr = Path(td) / "t.json"
                    sp.write_bytes(raw)
                    tr.write_text(json.dumps({
                        "trace_version": "0.1",
                        "spec_id": sp_obj["id"],
                        "spec_sha256": val["sha256"],
                        "adapter": "limit-test/1.0",
                        "cases": {
                            f1_c["id"]: {"steps": [{"op": f1_c["steps"][0]["op"], "input": {"items": list(range(length))}, "response": {"status": 401}}]},
                            f3["id"]: {"actual_output": f3["expected_output"]},
                        },
                    }), encoding="utf-8")
                    rec = verify.verify_trace_file(str(sp), str(tr))
                    self.assertEqual(rec["status"], "PASS", msg=f"verify seq input len={length}: {rec}")

        # 2. unordered_json arrays: 256 PASSES both validate & verify; 257 FAILS both
        base_un = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        for length in (256, 257):
            sp_obj = copy.deepcopy(base_un)
            sp_obj["acceptance_fixtures"] = [
                {
                    "id": "F-1",
                    "scenario": "Unordered JSON limit boundary test",
                    "operation": "convert",
                    "evidence": "contract_derived",
                    "given_input": {"rows": ["a"]},
                    "expected_output": {"ids": list(range(length))},
                    "comparison": "unordered_json",
                    "must_not_happen": ["Drops an id"],
                },
                {
                    "id": "F-2",
                    "scenario": "Second fixture required by 2..20 schema minimum",
                    "operation": "convert",
                    "evidence": "contract_derived",
                    "given_input": {"rows": ["b"]},
                    "expected_output": {"ids": [1, 2]},
                    "comparison": "unordered_json",
                    "must_not_happen": ["Reorders falsely"],
                },
            ]
            raw = json.dumps(sp_obj).encode("utf-8")
            val = validator.validate_bytes_full(raw)
            expected = "PASS" if length <= 256 else "FAIL"
            self.assertEqual(val["status"], expected, msg=f"validate unordered_json len={length}: {val['findings']}")
            if length <= 256:
                with tempfile.TemporaryDirectory() as td:
                    sp = Path(td) / "u.json"
                    tr = Path(td) / "t.json"
                    sp.write_bytes(raw)
                    tr.write_text(json.dumps({
                        "trace_version": "0.1",
                        "spec_id": sp_obj["id"],
                        "spec_sha256": val["sha256"],
                        "adapter": "limit-test/1.0",
                        "cases": {
                            "F-1": {"actual_output": {"ids": list(reversed(range(length)))}},
                            "F-2": {"actual_output": {"ids": [2, 1]}},
                        },
                    }), encoding="utf-8")
                    rec = verify.verify_trace_file(str(sp), str(tr))
                    self.assertEqual(rec["status"], "PASS", msg=f"verify unordered_json len={length}: {rec}")

    def test_quickstart_walkthrough_end_to_end_and_schemas(self) -> None:
        # 1. Both trace.v1 and verify-receipt.v1 schemas parse cleanly as Draft 2020-12 JSON Schemas
        for sname in ("trace.v1.schema.json", "verify-receipt.v1.schema.json"):
            s = json.loads((ROOT / "schemas" / sname).read_text(encoding="utf-8"))
            self.assertEqual(s["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertTrue(s["$id"].startswith("https://ghostspec.ai/schemas/"))

        # 2. Walkthrough spec passes validate & scrub
        val = validator.validate_file_full(str(WALKTHROUGH_SPEC))
        self.assertEqual(val["status"], "PASS", val["findings"])
        scr = scrubber.scrub_file(str(WALKTHROUGH_SPEC))
        self.assertEqual(scr["status"], "CLEAN", scr["findings"])

        # 3. Run walkthrough adapter (inside Seatbelt on macOS, directly elsewhere) and verify PASS + --break-avg FAIL
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            trace_ok = td_p / "trace.json"
            if platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists():
                r_sb = run_cli(
                    "run-sandboxed", str(WALKTHROUGH_SPEC),
                    "--stage", f"{WALKTHROUGH_DIR / 'rebuilt'}:.",
                    "--keep-dir",
                    "--", "python3", "run_tests.py", "--out", "trace.json",
                )
                self.assertEqual(r_sb.returncode, 0, msg=r_sb.stderr + r_sb.stdout)
                m_ws = re.search(r"Kept workspace dir:\s*(.+)", r_sb.stderr)
                self.assertIsNotNone(m_ws, msg=r_sb.stderr)
                kept_ws = Path(m_ws.group(1).strip())
                trace_ok.write_bytes((kept_ws / "trace.json").read_bytes())
                # Cleanup kept root dir
                m_root = re.search(r"Kept sandbox dir:\s*(.+)", r_sb.stderr)
                if m_root:
                    import shutil
                    shutil.rmtree(m_root.group(1).strip(), ignore_errors=True)
            else:
                brief_path = td_p / "behavioral_brief.json"
                r_cb = run_cli("compile-brief", str(WALKTHROUGH_SPEC), "-o", str(brief_path))
                self.assertEqual(r_cb.returncode, 0, msg=r_cb.stderr)
                r_ad = subprocess.run(
                    [sys.executable, str(WALKTHROUGH_DIR / "rebuilt" / "run_tests.py"), "--brief", str(brief_path), "--out", str(trace_ok)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r_ad.returncode, 0, msg=r_ad.stderr)

            r_ver = run_cli("verify", str(WALKTHROUGH_SPEC), str(trace_ok), "--json")
            self.assertEqual(r_ver.returncode, 0, msg=r_ver.stderr + r_ver.stdout)
            rec = json.loads(r_ver.stdout)
            self.assertEqual(rec["status"], "PASS")
            self.assertTrue(rec["spec_sha256_bound"])
            self.assertEqual(rec["warnings"], [])
            self.assertEqual(rec["passed_count"], 2)
            # P2.3: Walkthrough adapter preserves exact Decimal tokens (no float() conversion: 0.1+0.2 == 0.3, 3.50 exact)
            trace_text = trace_ok.read_text(encoding="utf-8")
            self.assertIn("0.3", trace_text)
            self.assertIn("0.15", trace_text)
            self.assertNotIn("0.30000000000000004", trace_text)
            # Direct round-trip proof on high-precision .01 Decimal that float() would corrupt
            hp_brief = td_p / "hp_brief.json"
            hp_trace = td_p / "hp_trace.json"
            hp_brief.write_text(json.dumps({
                "spec_id": "csv-totals",
                "resolved_adaptation_choices": {"rounding_mode": "half_up"},
                "acceptance_fixtures": [{
                    "id": "F-HP",
                    "given_input": {"amounts": [100000000000000.00, 0.01]},
                }],
            }).replace("100000000000000.0", "100000000000000.00"), encoding="utf-8")
            subprocess.run(
                [sys.executable, str(WALKTHROUGH_DIR / "rebuilt" / "run_tests.py"), "--brief", str(hp_brief), "--out", str(hp_trace)],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("100000000000000.01", hp_trace.read_text(encoding="utf-8"))

            # Negative demo: --break-avg fails verification
            trace_bad = td_p / "trace_bad.json"
            brief_path = td_p / "behavioral_brief2.json"
            run_cli("compile-brief", str(WALKTHROUGH_SPEC), "-o", str(brief_path))
            subprocess.run(
                [sys.executable, str(WALKTHROUGH_DIR / "rebuilt" / "run_tests.py"), "--brief", str(brief_path), "--out", str(trace_bad), "--break-avg"],
                capture_output=True, text=True, check=True,
            )
            r_ver_bad = run_cli("verify", str(WALKTHROUGH_SPEC), str(trace_bad), "--json")
            self.assertEqual(r_ver_bad.returncode, 1)
            self.assertEqual(json.loads(r_ver_bad.stdout)["status"], "FAIL")

    def test_scrubber_lowercase_iban_aws_secret_and_strict_mode(self) -> None:
        # Lowercase & mixed-case valid mod-97 IBAN caught; CamelCase MT940StatementBlock & synthetic lowercase allowed
        self.assertTrue(any(f["code"] == "IBAN_LEAK" for f in scrubber.scrub_text("acct nl91abna0417164300")))
        self.assertTrue(any(f["code"] == "IBAN_LEAK" for f in scrubber.scrub_text("acct Nl91abna0417164300")))
        self.assertEqual(scrubber.scrub_text("Entity MT940StatementBlock uses nl00bank0000000001"), [])
        self.assertIn("[REDACTED:IBAN]", scrubber.redact_spans("acct nl91abna0417164300"))
        self.assertEqual(scrubber.redact_spans("MT940StatementBlock"), "MT940StatementBlock")

        # AWS Secret Access Key pattern caught
        aws_findings = scrubber.scrub_text("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        self.assertTrue(any(f["code"] == "SECRET_LEAK" for f in aws_findings), aws_findings)

        # scrub --strict exits 1 on WARN-only spec (UUID), non-strict exits 0
        spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        spec["intent"]["notes"] = "Sample synthetic correlation id 550e8400-e29b-41d4-a716-446655440000"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "warn.ghostspec.json"
            p.write_text(json.dumps(spec), encoding="utf-8")
            r_norm = run_cli("scrub", str(p), "--json")
            self.assertEqual(r_norm.returncode, 0, msg=r_norm.stderr)
            self.assertEqual(json.loads(r_norm.stdout)["warn_count"], 1)
            r_strict = run_cli("scrub", str(p), "--strict", "--json")
            self.assertEqual(r_strict.returncode, 1, msg=r_strict.stderr)

    def test_cli_online_incomplete_verify_warnings_ssrf_proxy_and_stage_denylist(self) -> None:
        # 1. validate --online emits consistent status=INCOMPLETE (local_status=PASS) in JSON & [INCOMPLETE] in text on exit 3
        fake_res = {
            "file": "demo.ghostspec.json",
            "status": "INCOMPLETE",
            "local_status": "PASS",
            "sha256": "a" * 64,
            "schema_version": "0.2",
            "bytes": 1000,
            "raw_bytes": 1000,
            "minified_bytes": 900,
            "block_count": 0,
            "warn_count": 0,
            "findings": [],
            "package_reports": [{
                "ecosystem": "pypi",
                "name": "httpx",
                "identity_status": "UNREACHABLE",
                "advisory_status": "SKIPPED",
                "age_days": None,
                "osv_advisories": [],
                "install_scripts": False,
                "policy_result": "INCOMPLETE",
            }],
            "online_incomplete": True,
        }
        buf = io.StringIO()
        with mock.patch.object(cli, "validate_file_full", return_value=copy.deepcopy(fake_res)), redirect_stdout(buf):
            rc = cli.main(["validate", "demo.ghostspec.json", "--online"])
        self.assertEqual(rc, 3)
        self.assertIn("[INCOMPLETE]", buf.getvalue())
        self.assertNotIn("[PASS]", buf.getvalue())

        buf_json = io.StringIO()
        with mock.patch.object(cli, "validate_file_full", return_value=copy.deepcopy(fake_res)), redirect_stdout(buf_json):
            rc_j = cli.main(["validate", "demo.ghostspec.json", "--online", "--json"])
        self.assertEqual(rc_j, 3)
        parsed_j = json.loads(buf_json.getvalue())
        self.assertEqual(parsed_j["status"], "INCOMPLETE")
        self.assertEqual(parsed_j["local_status"], "PASS")
        self.assertTrue(parsed_j["online_incomplete"])

        # End-to-end validate_bytes_full with online=True + INCOMPLETE package report returns status=INCOMPLETE & local_status=PASS
        with mock.patch.object(
            validator,
            "verify_packages_online",
            return_value=([{"ecosystem": "pypi", "name": "httpx", "policy_result": "INCOMPLETE"}], []),
        ):
            res_inc = validator.validate_bytes_full(EXAMPLE_MT940.read_bytes(), online=True)
        self.assertEqual(res_inc["status"], "INCOMPLETE")
        self.assertEqual(res_inc["local_status"], "PASS")
        self.assertTrue(res_inc["online_incomplete"])

        # publish-static --online prints [INCOMPLETE] on stderr when returning exit 3
        with tempfile.TemporaryDirectory() as td_pub:
            err_pub = io.StringIO()
            with (
                mock.patch.object(cli, "verify_packages_online", return_value=([{"policy_result": "INCOMPLETE"}], [])),
                redirect_stderr(err_pub),
            ):
                rc_pub = cli.main(["publish-static", str(EXAMPLE_MT940), "--out", str(Path(td_pub) / "out"), "--online"])
            self.assertEqual(rc_pub, 3)
            self.assertIn("[INCOMPLETE]", err_pub.getvalue())

        # 2. verify warns when spec_sha256 is omitted & surfaces manual prose negative count
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            tr = td_p / "trace.json"
            spec_mt = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
            cases = {fx["id"]: {"actual_output": fx["expected_output"]} for fx in spec_mt["acceptance_fixtures"]}
            tr.write_text(json.dumps({
                "trace_version": "0.1",
                "spec_id": spec_mt["id"],
                "adapter": "warn-test/1.0",
                "cases": cases,
            }), encoding="utf-8")
            r_txt = run_cli("verify", str(EXAMPLE_MT940), str(tr))
            self.assertEqual(r_txt.returncode, 0, msg=r_txt.stderr + r_txt.stdout)
            self.assertIn("WARN: Trace omitted optional 'spec_sha256'", r_txt.stdout)
            self.assertIn("prose negative(s) require manual review", r_txt.stdout)

        # 3. fetch pre-connect DNS guard rejects private/loopback/link-local/CGNAT IPs and accepts public IP
        for bad_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1"):
            fam = socket.AF_INET6 if ":" in bad_ip else socket.AF_INET
            with mock.patch.object(fetch.socket, "getaddrinfo", return_value=[(fam, socket.SOCK_STREAM, 6, "", (bad_ip, 443))]):
                with self.assertRaises(ValueError, msg=f"Must reject resolved IP {bad_ip}"):
                    fetch._check_resolved_host_public("evil.example")
        with mock.patch.object(fetch.socket, "getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]):
            fetch._check_resolved_host_public("example.com")

        # 4. ProxyHandler({}) disables default environment proxy routing in fetch and validator openers
        for opener in (fetch._NO_REDIRECT_OPENER, validator._NO_REDIRECT_OPENER):
            proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
            self.assertEqual(proxy_handlers, [], "Unexpected ProxyHandler active on opener")

        # 5. Expanded --stage sensitive basename denylist
        for bad_name in ("id_rsa", "id_ed25519", "bundle.pfx", ".netrc", "credentials.json", "secrets.env"):
            self.assertTrue(sandbox._is_sensitive_stage_basename(bad_name), f"{bad_name} must be denied")


if __name__ == "__main__":
    unittest.main()
