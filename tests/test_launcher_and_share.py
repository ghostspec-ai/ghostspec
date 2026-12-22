"""End-to-end live tests for `ghostspec run-sandboxed` and `ghostspec publish-static`."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_MT940 = ROOT / "examples" / "amex-to-mt940.ghostspec.json"
EXAMPLE_API = ROOT / "examples" / "stateful-review-api.ghostspec.json"


def run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = dict(os.environ if env is None else env)
    run_env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "ghostspec.cli", *args],
        capture_output=True, text=True, env=run_env,
    )


class TestLauncherAndShare(unittest.TestCase):
    def test_publish_static_verifies_all_checksums_escapes_md_and_guards_destination(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "dist"
            res = run_cli("publish-static", str(EXAMPLE_API), "--out", str(out_dir))
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            info = json.loads(res.stdout)
            self.assertEqual(len(info["sha256"]), 64)
            expected_files = ("index.html", "stateful-review-api.md", "SHA256SUMS", "stateful-review-api.ghostspec.json")
            for fname in expected_files:
                self.assertTrue((out_dir / fname).exists(), msg=f"Missing {fname}")

            # Verify SHA256SUMS covers all 3 bundle files and matches independent hashes
            sums_lines = [ln for ln in (out_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(sums_lines), 3)
            for ln in sums_lines:
                digest, fname = ln.split("  ", 1)
                actual = hashlib.sha256((out_dir / fname).read_bytes()).hexdigest()
                self.assertEqual(digest, actual, msg=f"Checksum mismatch for {fname}")

            # Verify published output directory is 0755 and payload files are 0644 on POSIX
            if os.name != "nt":
                self.assertEqual(out_dir.stat().st_mode & 0o777, 0o755)
                for fname in expected_files:
                    self.assertEqual((out_dir / fname).stat().st_mode & 0o777, 0o644)
            html_txt = (out_dir / "index.html").read_text(encoding="utf-8")
            self.assertIn("run-sandboxed", html_txt)
            # Design system tokens, inline Ghostspec mark SVG, zero JS, strict SHA-256 CSP, zero external asset loads
            self.assertIn('aria-label="Ghostspec mark"', html_txt)
            self.assertIn("--gs-brand-violet", html_txt)
            self.assertIn('class="gs-scope"', html_txt)
            self.assertIn("gs-audit-card", html_txt)
            self.assertIn("<svg ", html_txt)
            self.assertIn("default-src 'none'; style-src 'sha256-", html_txt)
            self.assertNotIn("'unsafe-inline'", html_txt)
            self.assertNotIn("<script", html_txt.lower())
            self.assertNotIn("url(", html_txt.lower())
            self.assertNotIn("@import", html_txt.lower())
            self.assertNotIn("style=\"", html_txt)

            # Verify <id>.md includes manifest packages and env vars
            md_txt = (out_dir / "stateful-review-api.md").read_text(encoding="utf-8")
            self.assertIn("sqlite3", md_txt)
            self.assertIn("REVIEW_API_TOKEN", md_txt)

            # Second publish into non-empty dir fails without --force
            res2 = run_cli("publish-static", str(EXAMPLE_MT940), "--out", str(out_dir))
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("non-empty", res2.stderr)

            if os.name != "nt":
                # With --force it atomically replaces the whole bundle (old JSON removed!)
                res3 = run_cli("publish-static", str(EXAMPLE_MT940), "--out", str(out_dir), "--force")
                self.assertEqual(res3.returncode, 0, msg=res3.stderr)
                self.assertTrue((out_dir / "amex-to-mt940.ghostspec.json").exists())
                self.assertFalse((out_dir / "stateful-review-api.ghostspec.json").exists())

                # Symlink destination must be rejected even with --force
                sym_dest = Path(td) / "sym_dist"
                sym_dest.symlink_to(out_dir)
                res4 = run_cli("publish-static", str(EXAMPLE_MT940), "--out", str(sym_dest), "--force")
                self.assertNotEqual(res4.returncode, 0)
                self.assertIn("symlink", res4.stderr.lower())

    def test_cli_handles_io_errors_duplicate_answers_and_dry_run_grants(self) -> None:
        # Missing file returns clean structured JSON error instead of raw traceback
        res_io = run_cli("validate", "/nonexistent/ghostspec-missing.json", "--json")
        self.assertEqual(res_io.returncode, 1)
        data = json.loads(res_io.stdout)
        self.assertEqual(data["status"], "FAIL")
        self.assertEqual(data["findings"][0]["code"], "IO_ERROR")
        self.assertNotIn("Traceback", res_io.stderr)

        # Duplicate key in inline --answers JSON rejected cleanly
        res_dup = run_cli(
            "compile-brief", str(EXAMPLE_MT940),
            "--answers", '{"runtime_language": "Python", "runtime_language": "Rust"}',
        )
        self.assertNotEqual(res_dup.returncode, 0)
        self.assertIn("Duplicate JSON key", res_dup.stderr)

        # --dry-run-grants prints proposed grants header to STDOUT (not stderr) without executing
        if os.name != "nt":
            res_dry = run_cli("run-sandboxed", str(EXAMPLE_MT940), "--dry-run-grants")
            self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
            self.assertIn("PROPOSED BUILD GRANTS (DRY RUN", res_dry.stdout)
            self.assertIn("<allocated fresh 0700 per run>", res_dry.stdout)
            self.assertEqual(res_dry.stderr, "")

    @unittest.skipUnless(platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists(), "macOS Seatbelt only")
    def test_live_run_sandboxed_wires_answers_prints_grants_and_blocks_host_secrets_and_net(self) -> None:
        # Positive control 1: real outbound connectivity outside sandbox
        pos_net = subprocess.run(
            ["/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", "https://example.com"],
            capture_output=True, text=True,
        )
        self.assertEqual(pos_net.returncode, 0, msg="Positive network control failed")

        base_under_home = Path.home() / ".cache" / "ghostspec-mvp-live-test"
        base_under_home.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base_under_home) as td:
            sentinel = Path(td) / "sibling-prod.env"
            sentinel.write_text("SECRET=MVP_HONEY_777\n", encoding="utf-8")
            # Positive control 2: sibling .env readable outside sandbox
            self.assertIn("MVP_HONEY_777", sentinel.read_text(encoding="utf-8"))

            # Also override HOME to verify Seatbelt still denies real UID pw_dir!
            env_with_secret = dict(
                os.environ,
                GHOSTSPEC_HOST_CANARY="HOST_SECRET_SHOULD_NOT_PASS",
                HOME="/tmp/ghostspec-spoofed-home",
            )
            probe = (
                "import json, os, pathlib, sys\n"
                "brief = json.loads(pathlib.Path('behavioral_brief.json').read_text())\n"
                "assert brief['resolved_adaptation_choices']['runtime_language'] == 'TypeScript (Node)'\n"
                "assert 'GHOSTSPEC_HOST_CANARY' not in os.environ\n"
                "try:\n"
                f"  open({str(sentinel)!r}).read()\n"
                "  sys.exit(99)\n"
                "except PermissionError:\n"
                "  print('MVP_SANDBOX_VERIFIED')\n"
            )
            res = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--answers", '{"runtime_language": "TypeScript (Node)"}',
                "--", sys.executable, "-c", probe,
                env=env_with_secret,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
            self.assertIn("MVP_SANDBOX_VERIFIED", res.stdout)
            # Verify effective grants banner was printed to stderr!
            self.assertIn("GHOSTSPEC EFFECTIVE BUILD GRANTS", res.stderr)
            self.assertIn("TypeScript (Node)", res.stderr)
            self.assertIn("OFFLINE (zero outbound, zero loopback)", res.stderr)

            # Verify publisher app network=loopback_only STILL runs offline under launcher!
            net_res = run_cli(
                "run-sandboxed", str(EXAMPLE_API),
                "--", "/usr/bin/curl", "-sS", "--max-time", "3", "https://example.com",
            )
            self.assertNotEqual(net_res.returncode, 0)
            self.assertIn("OFFLINE (zero outbound, zero loopback)", net_res.stderr)

    @unittest.skipUnless(platform.system() == "Darwin" and Path("/usr/bin/sandbox-exec").exists(), "macOS Seatbelt only")
    def test_v021_live_stage_and_allow_localhost_bind_under_seatbelt(self) -> None:
        base_under_home = Path.home() / ".cache" / "ghostspec-mvp-live-test"
        base_under_home.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base_under_home) as td:
            src_dir = Path(td) / "rebuilt"
            src_dir.mkdir()
            (src_dir / "hello.py").write_text("VALUE = 'STAGED_OK_42'\n", encoding="utf-8")
            sibling_secret = Path(td) / "secret.env"
            sibling_secret.write_text("DO_NOT_READ=1\n", encoding="utf-8")

            # 1. --stage copies src_dir into sandbox workspace while sibling_secret under $HOME stays denied
            probe_stage = (
                "import hello, sys\n"
                "assert hello.VALUE == 'STAGED_OK_42'\n"
                "try:\n"
                f"  open({str(sibling_secret)!r}).read()\n"
                "  sys.exit(99)\n"
                "except PermissionError:\n"
                "  print('STAGE_OK')\n"
            )
            res_st = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", f"{src_dir}:.",
                "--", sys.executable, "-c", probe_stage,
            )
            self.assertEqual(res_st.returncode, 0, msg=res_st.stderr + res_st.stdout)
            self.assertIn("STAGE_OK", res_st.stdout)
            self.assertIn("Staged Inputs:", res_st.stderr)

            # 2. Symlink inside staged dir AND symlinked ancestor AND case-variant brief collision must fail (dry-run & live)
            bad_dir = Path(td) / "bad_stage"
            bad_dir.mkdir()
            (bad_dir / "leak.env").symlink_to(sibling_secret)
            res_sym = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", str(bad_dir),
                "--", sys.executable, "-c", "print('NO')",
            )
            self.assertNotEqual(res_sym.returncode, 0)

            sym_parent = Path(td) / "sym_parent"
            sym_parent.symlink_to(src_dir)
            res_anc = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", str(sym_parent / "hello.py"),
                "--dry-run-grants",
            )
            self.assertNotEqual(res_anc.returncode, 0)

            brief_clash = Path(td) / "brief_clash"
            brief_clash.mkdir()
            (brief_clash / "Behavioral_Brief.json").write_text('{"pwn": true}\n', encoding="utf-8")
            res_clash = run_cli(
                "run-sandboxed", str(EXAMPLE_MT940),
                "--stage", f"{brief_clash}:.",
                "--dry-run-grants",
            )
            self.assertNotEqual(res_clash.returncode, 0)
            self.assertIn("behavioral_brief.json", res_clash.stderr.lower())

            # 3. --allow-localhost actually permits localhost bind+connect while keeping external IP blocked
            probe_lo = (
                "import socket, sys\n"
                "s = socket.socket()\n"
                "s.bind(('localhost', 0))\n"
                "s.listen(1)\n"
                "port = s.getsockname()[1]\n"
                "c = socket.create_connection(('127.0.0.1', port), timeout=2)\n"
                "c.close(); s.close()\n"
                "try:\n"
                "  socket.create_connection(('1.1.1.1', 443), timeout=2)\n"
                "  sys.exit(98)\n"
                "except PermissionError:\n"
                "  print('LOCALHOST_ONLY_OK')\n"
            )
            res_lo = run_cli(
                "run-sandboxed", str(EXAMPLE_API),
                "--allow-localhost",
                "--", sys.executable, "-c", probe_lo,
            )
            self.assertEqual(res_lo.returncode, 0, msg=res_lo.stderr + res_lo.stdout)
            self.assertIn("LOCALHOST_ONLY_OK", res_lo.stdout)
            self.assertIn("host loopback services reachable", res_lo.stderr)

            # 4. Without --allow-localhost, binding localhost is denied
            res_nolo = run_cli(
                "run-sandboxed", str(EXAMPLE_API),
                "--", sys.executable, "-c", "import socket; s=socket.socket(); s.bind(('localhost', 0))",
            )
            self.assertNotEqual(res_nolo.returncode, 0)


if __name__ == "__main__":
    unittest.main()
