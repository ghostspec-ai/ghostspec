"""Cross-platform unit tests for Linux bubblewrap/seccomp-BPF + live Linux kernel canary suite."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ghostspec import sandbox  # noqa: E402

EXAMPLE_V01 = ROOT / "examples" / "stateful-review-api.ghostspec.json"
EXAMPLE_MT940 = ROOT / "examples" / "amex-to-mt940.ghostspec.json"


def _run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = dict(os.environ if env is None else env)
    run_env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "ghostspec.cli", *args],
        capture_output=True, text=True, env=run_env,
    )


def _eval_seccomp_bpf(bpf_bytes: bytes, *, arch: int, nr: int, arg0: int = 0, arg1: int = 1) -> int:
    """Minimal deterministic cBPF evaluator for struct seccomp_data (little-endian 64-bit)."""
    seccomp_data = struct.pack("<IIQQQ", nr, arch, 0, arg0, arg1) + b"\x00" * 32
    assert len(bpf_bytes) % 8 == 0
    insns = [struct.unpack("<HBBI", bpf_bytes[i : i + 8]) for i in range(0, len(bpf_bytes), 8)]
    pc = 0
    acc = 0
    steps = 0
    while pc < len(insns):
        steps += 1
        assert steps <= 64, "BPF infinite loop"
        code, jt, jf, k = insns[pc]
        if code == 0x20:  # BPF_LD | BPF_W | BPF_ABS
            acc = struct.unpack("<I", seccomp_data[k : k + 4])[0]
            pc += 1
        elif code == 0x54:  # BPF_ALU | BPF_AND | BPF_K
            acc = acc & k
            pc += 1
        elif code == 0x15:  # BPF_JMP | BPF_JEQ | BPF_K
            pc += 1 + (jt if acc == k else jf)
        elif code == 0x35:  # BPF_JMP | BPF_JGE | BPF_K
            pc += 1 + (jt if acc >= k else jf)
        elif code == 0x06:  # BPF_RET | BPF_K
            return k
        else:
            raise AssertionError(f"Unexpected BPF opcode: {code:#x}")
    raise AssertionError("BPF fell off end without RET")


class TestLinuxBwrapDesignUnit(unittest.TestCase):
    def test_seccomp_bpf_offline_and_isolated_loopback_both_arches(self) -> None:
        cases = [
            ("x86_64", 0xC000003E, 0x40000003, 41, 53, 425, 1),   # write=1
            ("aarch64", 0xC00000B7, 0xC000003E, 198, 199, 425, 64),  # write=64
        ]
        for machine, good_arch, bad_arch, s_sock, s_pair, s_uring, s_write in cases:
            # Offline BPF: foreign arch & x32 ABI KILLED, io_uring/socket/socketpair EPERM, normal syscall ALLOW
            off_bpf = sandbox.build_linux_seccomp_bpf(machine, allow_isolated_loopback=False)
            self.assertEqual(_eval_seccomp_bpf(off_bpf, arch=bad_arch, nr=s_write), sandbox._SECCOMP_RET_KILL_THREAD)
            self.assertEqual(_eval_seccomp_bpf(off_bpf, arch=good_arch, nr=0x40000000 | s_sock, arg0=2), sandbox._SECCOMP_RET_KILL_THREAD)
            self.assertEqual(_eval_seccomp_bpf(off_bpf, arch=good_arch, nr=s_uring), sandbox._SECCOMP_RET_ERRNO_EPERM)
            self.assertEqual(_eval_seccomp_bpf(off_bpf, arch=good_arch, nr=s_sock, arg0=2), sandbox._SECCOMP_RET_ERRNO_EPERM)
            self.assertEqual(_eval_seccomp_bpf(off_bpf, arch=good_arch, nr=s_pair, arg0=1), sandbox._SECCOMP_RET_ERRNO_EPERM)
            self.assertEqual(_eval_seccomp_bpf(off_bpf, arch=good_arch, nr=s_write), sandbox._SECCOMP_RET_ALLOW)

            # Isolated loopback BPF: foreign arch & x32 ABI KILLED; allows AF_UNIX(1)/AF_INET(2)/AF_INET6(10)
            # ONLY with SOCK_STREAM(1)/SOCK_DGRAM(2) (+ optional SOCK_NONBLOCK|SOCK_CLOEXEC)
            lo_bpf = sandbox.build_linux_seccomp_bpf(machine, allow_isolated_loopback=True)
            self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=bad_arch, nr=s_write), sandbox._SECCOMP_RET_KILL_THREAD)
            self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=0x40000000 | s_sock, arg0=2, arg1=1), sandbox._SECCOMP_RET_KILL_THREAD)
            self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_uring), sandbox._SECCOMP_RET_ERRNO_EPERM)
            for fam in (1, 2, 10):
                for sock_t in (1, 2, 1 | 0o4000, 2 | 0o2000000, 1 | 0o4000 | 0o2000000):
                    self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_sock, arg0=fam, arg1=sock_t), sandbox._SECCOMP_RET_ALLOW)
                    self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_pair, arg0=fam, arg1=sock_t), sandbox._SECCOMP_RET_ALLOW)
                for bad_t in (3, 4, 5, 10, (1 << 32) | 1):  # SOCK_RAW, RDM, SEQPACKET, PACKET, non-zero high32
                    self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_sock, arg0=fam, arg1=bad_t), sandbox._SECCOMP_RET_ERRNO_EPERM)
                    self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_pair, arg0=fam, arg1=bad_t), sandbox._SECCOMP_RET_ERRNO_EPERM)
            for bad_fam in (0, 16, 17, (1 << 32) | 2):
                self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_sock, arg0=bad_fam, arg1=1), sandbox._SECCOMP_RET_ERRNO_EPERM)
                self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_pair, arg0=bad_fam, arg1=1), sandbox._SECCOMP_RET_ERRNO_EPERM)
            self.assertEqual(_eval_seccomp_bpf(lo_bpf, arch=good_arch, nr=s_write), sandbox._SECCOMP_RET_ALLOW)

        with self.assertRaises(ValueError):
            sandbox.build_linux_seccomp_bpf("riscv32")

    @unittest.skipIf(os.name == "nt", "POSIX symlink layout for Linux bwrap argv builder")
    def test_bwrap_argv_builder_enforces_unshare_clearenv_mounts_and_home_overlap_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_sys = root / "sysroot"
            (fake_sys / "usr" / "bin").mkdir(parents=True)
            (fake_sys / "usr" / "lib").mkdir(parents=True)
            (fake_sys / "usr" / "lib64").mkdir(parents=True)
            (fake_sys / "etc").mkdir(parents=True)
            (fake_sys / "etc" / "ld.so.cache").write_bytes(b"cache")
            (fake_sys / "bin").symlink_to("usr/bin")
            (fake_sys / "lib").symlink_to("usr/lib")
            (fake_sys / "lib64").symlink_to("usr/lib64")
            ws = root / "ws"
            sc = root / "sc"
            ws.mkdir()
            sc.mkdir()

            argv = sandbox.build_linux_bwrap_argv(
                "/usr/bin/bwrap",
                ws,
                sc,
                ["/usr/bin/python3", "-I", "/workspace/run.py"],
                seccomp_fd=7,
                home_roots=[Path("/home/alice")],
                runtime_probe_root=fake_sys,
            )
            for flag in (
                "--unshare-user", "--disable-userns", "--unshare-pid",
                "--unshare-ipc", "--unshare-uts", "--unshare-net",
                "--die-with-parent", "--new-session", "--clearenv",
                "--remount-ro", "--seccomp",
            ):
                self.assertIn(flag, argv)
            self.assertIn("--ro-bind", argv)
            self.assertEqual(argv[-4:], ["--", "/usr/bin/python3", "-I", "/workspace/run.py"])

            # Refuse runtime mount overlapping a protected home directory
            with self.assertRaises(RuntimeError):
                sandbox.build_linux_bwrap_argv(
                    "/usr/bin/bwrap", ws, sc, ["/usr/bin/true"],
                    seccomp_fd=7,
                    home_roots=[(fake_sys / "usr").resolve()],
                    runtime_probe_root=fake_sys,
                )


def _linux_bwrap_ready() -> bool:
    if platform.system() != "Linux":
        return False
    if os.environ.get("GHOSTSPEC_REQUIRE_BWRAP") == "1":
        return True
    return sandbox._find_trusted_bwrap() is not None


@unittest.skipUnless(_linux_bwrap_ready(), "Linux bubblewrap live canary suite (Linux only)")
class TestLinuxBwrapLiveCanaries(unittest.TestCase):
    def test_linux_live_filesystem_env_offline_network_and_staging(self) -> None:
        # Host sentinels in HOME and /tmp
        home_dir = Path.home() / ".cache" / "ghostspec-linux-canary"
        home_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=home_dir) as td_home, tempfile.TemporaryDirectory(prefix="ghostspec-host-tmp-") as td_tmp:
            home_secret = Path(td_home) / "prod.env"
            home_secret.write_text("SECRET=LINUX_HOME_CANARY_999\n", encoding="utf-8")
            tmp_secret = Path(td_tmp) / "host_tmp_secret.txt"
            tmp_secret.write_text("TMP_CANARY_888\n", encoding="utf-8")

            stage_dir = Path(td_home) / "staged_src"
            stage_dir.mkdir()
            (stage_dir / "helper.py").write_text("MARKER = 'STAGED_LINUX_OK'\n", encoding="utf-8")

            # Host TCP listener (must be unreachable in BOTH offline and isolated-loopback!)
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(5)
            host_port = srv.getsockname()[1]
            hits: list[bool] = []

            def _accept_loop() -> None:
                srv.settimeout(0.2)
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    try:
                        conn, _ = srv.accept()
                        hits.append(True)
                        conn.close()
                    except TimeoutError:
                        continue
                    except OSError:
                        break

            t = threading.Thread(target=_accept_loop, daemon=True)
            t.start()
            try:
                # 1. Offline mode: HOME/tmp hidden, env stripped, RO /usr/bin EROFS, socket() EPERM, staged file works
                probe = (
                    "import errno, json, os, pathlib, socket, sys\n"
                    "sys.path.insert(0, '/workspace')\n"
                    "import helper\n"
                    "assert helper.MARKER == 'STAGED_LINUX_OK'\n"
                    "brief = json.loads(pathlib.Path('/workspace/behavioral_brief.json').read_text())\n"
                    "assert brief['spec_id'] == 'amex-to-mt940'\n"
                    "assert 'GHOSTSPEC_HOST_CANARY' not in os.environ\n"
                    f"assert not pathlib.Path({str(home_secret)!r}).exists()\n"
                    f"assert not pathlib.Path({str(tmp_secret)!r}).exists()\n"
                    "pathlib.Path('/workspace/w.txt').write_text('ok')\n"
                    "pathlib.Path('/scratch/s.txt').write_text('ok')\n"
                    "try:\n"
                    "  pathlib.Path('/usr/bin/ghostspec_ro_test').write_text('no')\n"
                    "  sys.exit(91)\n"
                    "except OSError as exc:\n"
                    "  assert exc.errno == errno.EROFS, f'expected EROFS, got {exc.errno}'\n"
                    "try:\n"
                    "  socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    "  sys.exit(92)\n"
                    "except PermissionError:\n"
                    "  pass\n"
                    "print('LINUX_OFFLINE_CANARY_OK')\n"
                )
                res = _run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--stage", f"{stage_dir}:.",
                    "--", "/usr/bin/python3", "-I", "-c", probe,
                    env=dict(os.environ, GHOSTSPEC_HOST_CANARY="MUST_NOT_LEAK"),
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
                self.assertIn("LINUX_OFFLINE_CANARY_OK", res.stdout)
                self.assertIn("Linux bubblewrap", res.stderr)

                # 2. --allow-localhost MUST fail closed on Linux before payload execution
                res_bad_flag = _run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--allow-localhost",
                    "--", "/usr/bin/python3", "-I", "-c", "print('SHOULD_NOT_RUN')",
                )
                self.assertEqual(res_bad_flag.returncode, 2)
                self.assertNotIn("SHOULD_NOT_RUN", res_bad_flag.stdout)

                # 3. --allow-isolated-loopback: guest loopback works; host listener on host_port UNREACHABLE!
                iso_probe = (
                    "import socket, sys, threading\n"
                    "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    "s.bind(('127.0.0.1', 0)); s.listen(1)\n"
                    "p = s.getsockname()[1]\n"
                    "def srv():\n"
                    "  c, _ = s.accept(); c.sendall(b'NONCE_42'); c.close(); s.close()\n"
                    "threading.Thread(target=srv, daemon=True).start()\n"
                    "cli = socket.create_connection(('127.0.0.1', p), timeout=2)\n"
                    "assert cli.recv(16) == b'NONCE_42'\n"
                    "cli.close()\n"
                    "try:\n"
                    "  socket.socket(socket.AF_INET, socket.SOCK_RAW)\n"
                    "  sys.exit(94)\n"
                    "except PermissionError:\n"
                    "  pass\n"
                    "try:\n"
                    f"  socket.create_connection(('127.0.0.1', {host_port}), timeout=1)\n"
                    "  sys.exit(93)\n"
                    "except OSError:\n"
                    "  print('LINUX_ISO_LOOPBACK_OK')\n"
                )
                res_iso = _run_cli(
                    "run-sandboxed", str(EXAMPLE_V01),
                    "--allow-isolated-loopback",
                    "--", "/usr/bin/python3", "-I", "-c", iso_probe,
                )
                self.assertEqual(res_iso.returncode, 0, msg=res_iso.stderr + res_iso.stdout)
                self.assertIn("LINUX_ISO_LOOPBACK_OK", res_iso.stdout)
                self.assertEqual(hits, [], msg="Guest unexpectedly reached host loopback listener!")

                # 4. Timeout returns 124 and leaves no delayed marker
                res_to = _run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--timeout", "0.6",
                    "--", "/usr/bin/python3", "-I", "-c", "import time; time.sleep(10)",
                )
                self.assertEqual(res_to.returncode, 124)
            finally:
                srv.close()
                t.join(timeout=2.0)

    def test_linux_live_detached_grandchild_timeout_staging_rejections_and_e2e_verify(self) -> None:
        import re
        import shutil

        # 1. Detached setsid() grandchild starts (writes DETACHED_STARTED) and is killed when PID namespace tears down on timeout
        detached_script = (
            "import subprocess, sys, time\n"
            "subprocess.Popen(\n"
            "  ['/usr/bin/python3', '-I', '-c', \"import pathlib, time; pathlib.Path('/workspace/DETACHED_STARTED').write_text('1'); time.sleep(1.5); pathlib.Path('/workspace/LEAKED_DETACHED').write_text('x')\"],\n"
            "  start_new_session=True,\n"
            ")\n"
            "time.sleep(10)\n"
        )
        res_det = _run_cli(
            "run-sandboxed", str(EXAMPLE_MT940),
            "--timeout", "0.8", "--keep-dir",
            "--", "/usr/bin/python3", "-I", "-c", detached_script,
        )
        self.assertEqual(res_det.returncode, 124, msg=res_det.stderr + res_det.stdout)
        m = re.search(r"Kept sandbox dir:\s*(.+)", res_det.stderr)
        self.assertIsNotNone(m, msg=res_det.stderr)
        kept_dir = Path(m.group(1).strip())
        try:
            self.assertTrue((kept_dir / "workspace" / "DETACHED_STARTED").exists(), msg="Detached grandchild never started")
            time.sleep(1.8)
            self.assertFalse((kept_dir / "workspace" / "LEAKED_DETACHED").exists())
        finally:
            shutil.rmtree(kept_dir, ignore_errors=True)

        # 2. Ordinary non-zero exit code propagation
        res_exit = _run_cli(
            "run-sandboxed", str(EXAMPLE_MT940),
            "--", "/usr/bin/python3", "-I", "-c", "import sys; sys.exit(42)",
        )
        self.assertEqual(res_exit.returncode, 42)

        # 3. Staging rejections (symlink, hardlink, FIFO, case-variant behavioral_brief.json) leave no payload marker
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real_f = td_p / "real.txt"
            real_f.write_text("data\n", encoding="utf-8")
            sym_f = td_p / "sym.txt"
            sym_f.symlink_to(real_f)
            hard_f = td_p / "hard.txt"
            os.link(real_f, hard_f)
            fifo_f = td_p / "pipe.fifo"
            os.mkfifo(fifo_f)
            case_brief = td_p / "BEHAVIORAL_BRIEF.JSON"
            case_brief.write_text("{}", encoding="utf-8")
            for bad_stage in (str(sym_f), str(hard_f), str(fifo_f), f"{case_brief}:BEHAVIORAL_BRIEF.JSON"):
                r_bad = _run_cli(
                    "run-sandboxed", str(EXAMPLE_MT940),
                    "--stage", bad_stage,
                    "--", "/usr/bin/python3", "-I", "-c", "print('PAYLOAD_RAN')",
                )
                self.assertNotEqual(r_bad.returncode, 0, msg=f"Should have rejected {bad_stage}")
                self.assertNotIn("PAYLOAD_RAN", r_bad.stdout)

        # 4. End-to-end: run recipient adapter inside Linux bwrap -> emit trace -> verify on host
        spec_sha = hashlib.sha256(EXAMPLE_V01.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            adapter_p = Path(td) / "emit_trace.py"
            adapter_p.write_text(
                "import json, pathlib\n"
                "brief = json.loads(pathlib.Path('/workspace/behavioral_brief.json').read_text())\n"
                "assert brief['resolved_adaptation_choices'] == {'client_surface': 'cli_tool'}\n"
                "trace = {\n"
                "  'trace_version': '0.1',\n"
                "  'spec_id': 'stateful-review-api',\n"
                f"  'spec_sha256': {spec_sha!r},\n"
                "  'resolved_adaptation_choices': brief['resolved_adaptation_choices'],\n"
                "  'adapter': 'linux-bwrap-canary/1.0',\n"
                "  'cases': {\n"
                "    'F-1': {'steps': [{'op': 'get_inbox', 'input': {'authenticated': False}, 'response': {'status': 401, 'body': {'error': 'unauthorized'}}}], 'observed_calls': {'service:local_llm': 0}},\n"
                "    'F-2': {'steps': [\n"
                "      {'op': 'create_document', 'input': {'markdown': 'First draft'}, 'response': {'status': 201, 'body': {'id': 'd1', 'content_hash': 'h1'}}},\n"
                "      {'op': 'start_session', 'input': {'document_id': 'd1', 'content_hash': 'h1'}, 'response': {'status': 201, 'body': {'id': 's1'}}},\n"
                "      {'op': 'update_document', 'input': {'document_id': 'd1', 'markdown': 'Second draft'}, 'response': {'status': 200, 'body': {'content_hash': 'h2'}}},\n"
                "      {'op': 'finalize', 'input': {'session_id': 's1'}, 'response': {'status': 200, 'body': {'brief': 'Use concise wording.', 'conflict_copy_document_id': 'd2'}}},\n"
                "      {'op': 'read_document', 'input': {'document_id': 'd2'}, 'response': {'status': 200, 'body': {'current_markdown': 'Second draft', 'source': 'conflict-copy'}}},\n"
                "      {'op': 'read_document', 'input': {'document_id': 'd1'}, 'response': {'status': 200, 'body': {'current_markdown': 'Second draft', 'source': 'author'}}},\n"
                "    ], 'observed_calls': {'service:local_llm': 1}},\n"
                "  }\n"
                "}\n"
                "pathlib.Path('/workspace/trace.json').write_text(json.dumps(trace))\n",
                encoding="utf-8",
            )
            r_run = _run_cli(
                "run-sandboxed", str(EXAMPLE_V01),
                "--answers", '{"client_surface":"cli_tool"}',
                "--stage", f"{adapter_p}:emit_trace.py",
                "--keep-dir",
                "--", "/usr/bin/python3", "-I", "/workspace/emit_trace.py",
            )
            self.assertEqual(r_run.returncode, 0, msg=r_run.stderr + r_run.stdout)
            m2 = re.search(r"Kept sandbox dir:\s*(.+)", r_run.stderr)
            self.assertIsNotNone(m2, msg=r_run.stderr)
            kept2 = Path(m2.group(1).strip())
            try:
                r_ver = _run_cli(
                    "verify", str(EXAMPLE_V01), str(kept2 / "workspace" / "trace.json"),
                    "--answers", '{"client_surface":"cli_tool"}', "--json",
                )
                self.assertEqual(r_ver.returncode, 0, msg=r_ver.stderr + r_ver.stdout)
                rec = json.loads(r_ver.stdout)
                self.assertEqual(rec["status"], "PASS")
                self.assertEqual(rec["passed_count"], 2)
                self.assertEqual(len(rec["skipped_by_choice"]), 1)
            finally:
                shutil.rmtree(kept2, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
