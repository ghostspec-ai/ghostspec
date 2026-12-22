"""Tests for `ghostspec fetch`: URL policy, hash pin, byte cap, redirect refusal, and no-clobber atomic write."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ghostspec import __version__, cli  # noqa: E402
from ghostspec.fetch import check_fetch_url, download_bounded, fetch_spec, normalize_sha256  # noqa: E402
from ghostspec.validator import MAX_SPEC_BYTES, _NoRedirectHandler  # noqa: E402

URL = "https://ghostspec.ai/specs/demo.ghostspec.json"
BODY = b'{"schema_version": "0.1", "id": "demo"}\n'
BODY_SHA = hashlib.sha256(BODY).hexdigest()


class _FakeResponse(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200, headers: dict[str, str] | None = None) -> None:
        super().__init__(body)
        self.status = status
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v
        self.consumed = 0

    def read1(self, size: int = -1) -> bytes:
        chunk = super().read1(size)
        self.consumed += len(chunk)
        return chunk


class _FakeOpener:
    """Injectable transport: records requests and returns a canned response or raises a canned error."""

    def __init__(self, body: bytes = BODY, *, status: int = 200, headers: dict[str, str] | None = None, error: Exception | None = None) -> None:
        self.body, self.status, self.headers, self.error = body, status, headers, error
        self.requests: list[urllib.request.Request] = []

    def open(self, req: urllib.request.Request, timeout: float) -> _FakeResponse:
        self.requests.append(req)
        if self.error is not None:
            raise self.error
        return _FakeResponse(self.body, self.status, self.headers)


def _redirect_error(location: str) -> urllib.error.HTTPError:
    hdrs = Message()
    hdrs["Location"] = location
    return urllib.error.HTTPError(URL, 302, "Redirect blocked (302)", hdrs, io.BytesIO(b""))


class TestFetchUrlPolicy(unittest.TestCase):
    def test_accepts_public_https_host(self) -> None:
        self.assertEqual(check_fetch_url(URL), "ghostspec.ai")
        self.assertEqual(check_fetch_url("https://ghostspec.ai:443/specs/x.json?v=1"), "ghostspec.ai")

    def test_rejects_non_https_schemes(self) -> None:
        for url in ("http://ghostspec.ai/x.json", "file:///etc/passwd", "data:application/json,{}", "ftp://ghostspec.ai/x", "ghostspec.ai/x.json"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "https://"):
                check_fetch_url(url)

    def test_rejects_userinfo(self) -> None:
        for url in ("https://user:pw@ghostspec.ai/x.json", "https://user@ghostspec.ai/x.json", "https://ghostspec.ai@evil.example.com/x"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "credentials"):
                check_fetch_url(url)

    def test_rejects_non_default_ports(self) -> None:
        for url in ("https://ghostspec.ai:8443/x.json", "https://ghostspec.ai:/x.json", "https://ghostspec.ai:80/x.json"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "port"):
                check_fetch_url(url)

    def test_rejects_ip_literals_including_inet_aton_shorthand(self) -> None:
        for url in (
            "https://127.0.0.1/x.json",
            "https://10.0.0.5/x.json",
            "https://169.254.169.254/latest/meta-data",
            "https://8.8.8.8/x.json",
            "https://[::1]/x.json",
            "https://[fe80::1]:443/x.json",
            "https://127.1/x.json",
            "https://0x7f000001/x.json",
            "https://2130706433/x.json",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                check_fetch_url(url)

    def test_rejects_internal_and_single_label_hosts(self) -> None:
        overlong_host = ".".join(["a" * 60] * 4) + ".example.com"
        for url in (
            "https://localhost/x.json",
            "https://intranet/x.json",
            "https://foo.localhost/x",
            "https://spec.corp/x",
            "https://svc.internal/x",
            "https://a_b.example.com/x",
            "https://ghostspec.ai../x.json",
            f"https://{overlong_host}/x.json",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                check_fetch_url(url)
        self.assertEqual(check_fetch_url("https://ghostspec.ai./x.json"), "ghostspec.ai")

    def test_rejects_whitespace_and_control_chars(self) -> None:
        for url in ("https://ghostspec.ai/a b.json", "https://ghostspec.ai/x\r\nHost: evil", "https://ghostspec.ai/é.json"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "printable ASCII"):
                check_fetch_url(url)

    def test_sha256_normalization(self) -> None:
        self.assertEqual(normalize_sha256(BODY_SHA.upper()), BODY_SHA)
        self.assertEqual(normalize_sha256(f"sha256:{BODY_SHA}"), BODY_SHA)
        for bad in ("", "abc", BODY_SHA[:-1], BODY_SHA + "0", "g" * 64):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "64 hexadecimal"):
                normalize_sha256(bad)


class TestFetchSpec(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.out = self.td / "demo.ghostspec.json"

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_hash_match_writes_exact_bytes_0644_with_plain_user_agent(self) -> None:
        opener = _FakeOpener()
        info = fetch_spec(URL, BODY_SHA.upper(), self.out, opener=opener)
        self.assertEqual(info["status"], "FETCHED")
        self.assertEqual(info["sha256"], BODY_SHA)
        self.assertEqual(info["bytes"], len(BODY))
        self.assertEqual(self.out.read_bytes(), BODY)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o644)
        req = opener.requests[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(dict(req.header_items()), {"User-agent": f"ghostspec/{__version__}"})
        self.assertIsNone(req.data)
        self.assertEqual(sorted(p.name for p in self.td.iterdir()), [self.out.name])

    def test_hash_mismatch_writes_nothing(self) -> None:
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch.*Nothing written"):
            fetch_spec(URL, "0" * 64, self.out, opener=_FakeOpener())
        self.assertEqual(list(self.td.iterdir()), [])

    def test_oversize_body_fails_and_reads_at_most_cap_plus_one(self) -> None:
        big = b"x" * (MAX_SPEC_BYTES + 10_000)
        opener = _FakeOpener(big)
        resp_holder: list[_FakeResponse] = []
        orig_open = opener.open

        def spy(req: urllib.request.Request, timeout: float) -> _FakeResponse:
            resp = orig_open(req, timeout)
            resp_holder.append(resp)
            return resp

        opener.open = spy  # type: ignore[method-assign]
        with self.assertRaisesRegex(ValueError, f"exceeds the {MAX_SPEC_BYTES}-byte spec limit"):
            fetch_spec(URL, hashlib.sha256(big).hexdigest(), self.out, opener=opener)
        self.assertEqual(resp_holder[0].consumed, MAX_SPEC_BYTES + 1)
        self.assertEqual(list(self.td.iterdir()), [])

    def test_body_exactly_at_cap_is_accepted(self) -> None:
        body = b"y" * MAX_SPEC_BYTES
        fetch_spec(URL, hashlib.sha256(body).hexdigest(), self.out, opener=_FakeOpener(body))
        self.assertEqual(self.out.stat().st_size, MAX_SPEC_BYTES)

    def test_oversize_content_length_fails_before_reading(self) -> None:
        opener = _FakeOpener(BODY, headers={"Content-Length": str(MAX_SPEC_BYTES + 1)})
        with self.assertRaisesRegex(ValueError, "Content-Length"):
            fetch_spec(URL, BODY_SHA, self.out, opener=opener)
        self.assertFalse(self.out.exists())

    def test_redirect_fails_naming_location_host_without_following(self) -> None:
        opener = _FakeOpener(error=_redirect_error("https://evil.example.net/payload.json"))
        with self.assertRaisesRegex(ValueError, r"Redirect refused \(HTTP 302\) to host 'evil.example.net'; not followed"):
            fetch_spec(URL, BODY_SHA, self.out, opener=opener)
        self.assertEqual(len(opener.requests), 1)
        self.assertFalse(self.out.exists())

    def test_non_200_status_fails(self) -> None:
        with self.assertRaisesRegex(ValueError, "HTTP 204"):
            fetch_spec(URL, BODY_SHA, self.out, opener=_FakeOpener(status=204))
        err = urllib.error.HTTPError(URL, 404, "Not Found", Message(), io.BytesIO(b""))
        with self.assertRaisesRegex(ValueError, "HTTP 404"):
            fetch_spec(URL, BODY_SHA, self.out, opener=_FakeOpener(error=err))
        self.assertFalse(self.out.exists())

    def test_rejected_urls_never_touch_the_network(self) -> None:
        for url in ("http://ghostspec.ai/x.json", "https://u:p@ghostspec.ai/x.json", "https://192.168.1.10/x.json", "https://ghostspec.ai:8443/x"):
            opener = _FakeOpener()
            with self.subTest(url=url), self.assertRaises(ValueError):
                fetch_spec(url, BODY_SHA, self.out, opener=opener)
            self.assertEqual(opener.requests, [])
        self.assertFalse(self.out.exists())

    def test_existing_file_not_clobbered_without_force(self) -> None:
        self.out.write_bytes(b"original")
        opener = _FakeOpener()
        with self.assertRaisesRegex(ValueError, "already exists"):
            fetch_spec(URL, BODY_SHA, self.out, opener=opener)
        self.assertEqual(self.out.read_bytes(), b"original")
        self.assertEqual(opener.requests, [])

    def test_existing_file_replaced_with_force(self) -> None:
        self.out.write_bytes(b"original")
        fetch_spec(URL, BODY_SHA, self.out, force=True, opener=_FakeOpener())
        self.assertEqual(self.out.read_bytes(), BODY)

    @unittest.skipIf(os.name == "nt", "POSIX symlink creation without elevated privileges")
    def test_symlink_destination_refused_even_with_force(self) -> None:
        target = self.td / "target.txt"
        target.write_bytes(b"keep")
        os.symlink(target, self.out)
        with self.assertRaisesRegex(ValueError, "non-regular destination"):
            fetch_spec(URL, BODY_SHA, self.out, force=True, opener=_FakeOpener())
        self.assertEqual(target.read_bytes(), b"keep")

    def test_invalid_timeout_rejected(self) -> None:
        for t in (0.0, -1.0, float("nan"), float("inf"), 121.0):
            with self.subTest(t=t), self.assertRaisesRegex(ValueError, "--timeout"):
                fetch_spec(URL, BODY_SHA, self.out, timeout=t, opener=_FakeOpener())

    def test_cli_json_and_text_output(self) -> None:
        with mock.patch("ghostspec.fetch._NO_REDIRECT_OPENER", _FakeOpener()):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["fetch", URL, "--sha256", BODY_SHA, "-o", str(self.out), "--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["status"], "FETCHED")
        self.assertEqual(out["next_step"], f"ghostspec validate {self.out} --online")

        other = self.td / "with space.json"
        with mock.patch("ghostspec.fetch._NO_REDIRECT_OPENER", _FakeOpener()):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["fetch", URL, "--sha256", BODY_SHA, "-o", str(other)])
        self.assertEqual(rc, 0)
        self.assertIn(f"Next: ghostspec validate '{other}' --online", buf.getvalue())

    def test_cli_failure_exit_1_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["fetch", "http://ghostspec.ai/x.json", "--sha256", BODY_SHA, "-o", str(self.out), "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(buf.getvalue())["status"], "FAIL")
        self.assertFalse(self.out.exists())


class _LocalHandler(BaseHTTPRequestHandler):
    hits: list[tuple[str, dict[str, str]]] = []

    def log_message(self, *args: object) -> None:  # silence test output
        pass

    def do_GET(self) -> None:  # noqa: N802
        type(self).hits.append((self.path, dict(self.headers.items())))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/target")
            self.end_headers()
            return
        if self.path == "/big":
            # No Content-Length: forces the streaming cap rather than the header pre-check.
            self.send_response(200)
            self.end_headers()
            chunk = b"z" * 65_536
            try:
                for _ in range(32):
                    self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)


class TestDownloadOverRealSocket(unittest.TestCase):
    """Exercises the real no-redirect handler over a loopback socket (bypassing the https-only URL policy)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _LocalHandler.hits = []

    def test_ok_sends_only_plain_user_agent_and_no_cookie(self) -> None:
        data = download_bounded(f"{self.base}/spec.json", timeout=5.0, opener=self.opener)
        self.assertEqual(data, BODY)
        _, headers = _LocalHandler.hits[0]
        self.assertEqual(headers.get("User-Agent"), f"ghostspec/{__version__}")
        self.assertNotIn("Cookie", headers)
        self.assertNotIn("Authorization", headers)

    def test_redirect_not_followed(self) -> None:
        with self.assertRaisesRegex(ValueError, r"Redirect refused \(HTTP 302\) to host '127.0.0.1'"):
            download_bounded(f"{self.base}/redirect", timeout=5.0, opener=self.opener)
        self.assertEqual([p for p, _ in _LocalHandler.hits], ["/redirect"])

    def test_streamed_oversize_aborts(self) -> None:
        with self.assertRaisesRegex(ValueError, f"exceeds the {MAX_SPEC_BYTES}-byte spec limit"):
            download_bounded(f"{self.base}/big", timeout=5.0, opener=self.opener)


if __name__ == "__main__":
    unittest.main()
