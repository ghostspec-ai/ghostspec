"""Tests for local-first privacy scrubber and signal extractor."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ghostspec.scrubber import extract_signals, redact_spans, scrub_file, scrub_text  # noqa: E402

EXAMPLE_MT940 = ROOT / "examples" / "amex-to-mt940.ghostspec.json"
EXAMPLE_API = ROOT / "examples" / "stateful-review-api.ghostspec.json"


class TestScrubber(unittest.TestCase):
    def test_catches_secrets_iban_private_ip_and_word_boundary_terms(self) -> None:
        self.assertEqual(scrub_text("Please discard unused rows with NL00BANK0000000001", ["Card"]), [])
        findings = scrub_text(
            "Key AKIAIOSFODNN7EXAMPLE IBAN NL62INGB0000002008 IP 192.168.7.100 client AcmeCorp email ops@acme.nl",
            ["AcmeCorp"],
        )
        codes = {f["code"] for f in findings}
        self.assertIn("SECRET_LEAK", codes)
        self.assertIn("IBAN_LEAK", codes)
        self.assertIn("INTERNAL_IP_LEAK", codes)
        self.assertIn("CLIENT_TERM_LEAK", codes)
        self.assertIn("PII_OR_ENV_LEAK", codes)

    def test_extract_signals_skips_symlinks_redacts_full_pem_and_parses_pyproject_with_extras(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            outside = td_p / "outside_secret.md"
            outside.write_text("TOP SECRET OUTSIDE REPO", encoding="utf-8")
            repo = td_p / "repo"
            repo.mkdir()
            (repo / ".env").write_text("API_KEY=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            if os.name != "nt":
                (repo / "README.md").symlink_to(outside)
            (repo / "CLAUDE.md").write_text(
                "Notes\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n"
                "SUPER_SECRET_KEY_BODY_LINE_2\n-----END PRIVATE KEY-----\nAfter\n",
                encoding="utf-8",
            )
            (repo / "pyproject.toml").write_text(
                '[project]\nname="demo"\ndependencies=["uvicorn[standard]>=0.29.0","playwright>=1.58.0"]\n',
                encoding="utf-8",
            )
            sig = extract_signals(repo, include_excerpts=True)
            self.assertNotIn("README.md", sig["agent_docs"])
            self.assertEqual(sig["dependency_names"]["pyproject.toml"], ["playwright", "uvicorn"])
            self.assertGreaterEqual(sig["skipped_sensitive_or_ignored_count"], 2 if os.name != "nt" else 1)
            doc_text = sig["agent_docs"]["CLAUDE.md"]
            self.assertNotIn("MIIEvQIBADAN", doc_text)
            self.assertNotIn("SUPER_SECRET_KEY_BODY_LINE_2", doc_text)
            self.assertIn("[REDACTED:PEM Private Key]", doc_text)
            self.assertIn("After", doc_text)

    def test_scrub_file_catches_non_synthetic_fixture_credentials_and_passes_examples(self) -> None:
        self.assertEqual(scrub_file(str(EXAMPLE_MT940))["status"], "CLEAN")
        self.assertEqual(scrub_file(str(EXAMPLE_API))["status"], "CLEAN")

        import json
        spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        spec["acceptance_fixtures"][0]["given_input"] = {"password": "RealProdPassword!987"}
        with tempfile.NamedTemporaryFile("w", suffix=".ghostspec.json", delete=False, encoding="utf-8") as tf:
            json.dump(spec, tf)
            p = Path(tf.name)
        try:
            res = scrub_file(str(p))
            self.assertEqual(res["status"], "LEAKS_DETECTED")
            self.assertTrue(
                any(
                    f["code"] == "STRUCTURED_SECRET_VALUE"
                    and f.get("path", "").startswith("$.acceptance_fixtures[0].given_input[key#")
                    for f in res["findings"]
                )
            )
        finally:
            p.unlink(missing_ok=True)

    def test_v021_client_term_substrings_synthetic_prefix_ssrf_and_swift_monorepo_extract(self) -> None:
        import json

        # Compound/CamelCase/snake_case/acronym leaks caught; short terms stay bounded
        f1 = scrub_text("Uses iTerm2 and iterm2_applescript with DemoBrandTablet", ["iterm", "DemoBrand"])
        self.assertEqual(sum(1 for f in f1 if f["code"] == "CLIENT_TERM_LEAK"), 2)
        self.assertEqual(scrub_text("column width is 40px", ["acme"]), [])
        self.assertEqual(len(scrub_text("calls acme_api endpoint", ["acme"])), 1)
        self.assertEqual(len(scrub_text("ACMEClient uses https://node.ts.net/api", ["ACME"])), 2)
        red = redact_spans("ACMEClient uses https://node.ts.net/api", ["ACME"])
        self.assertNotIn("ACME", red)
        self.assertNotIn("node.ts.net", red)

        # synthetic-* fixture prefix accepted & security_invariants SSRF metadata IP allowed
        spec = json.loads(EXAMPLE_MT940.read_text(encoding="utf-8"))
        spec["acceptance_fixtures"][0]["given_input"] = {"webhook_secret": "synthetic-webhook-key-001"}
        spec["security_invariants"].append("Block cloud metadata 169.254.169.254 and 10.0.0.0/8 SSRF targets.")
        with tempfile.NamedTemporaryFile("w", suffix=".ghostspec.json", delete=False, encoding="utf-8") as tf:
            json.dump(spec, tf)
            p = Path(tf.name)
        try:
            self.assertEqual(scrub_file(p)["status"], "CLEAN")
        finally:
            p.unlink(missing_ok=True)

        # extract_signals: Package.swift URL parsing, Package.resolved, .swift annotations, nested monorepo AGENTS.md, counts_only privacy
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "secret-client-repo"
            (repo / "apps" / "api").mkdir(parents=True)
            (repo / "Sources").mkdir()
            (repo / "README.md").write_text("Reach https://box.lan/x and node.ts.net for DemoBrandCorp.\n" + ("a" * 4500), encoding="utf-8")
            (repo / "apps" / "api" / "AGENTS.md").write_text("Nested API guide.", encoding="utf-8")
            (repo / "Package.resolved").write_text(json.dumps({"pins": [{"identity": "swift-markdown-ui"}]}), encoding="utf-8")
            (repo / "Package.swift").write_text(
                'dependencies: [.package(url: "https://github.com/org/SwiftKit.git?ref=1#frag", from: "1.0.0")]\n',
                encoding="utf-8",
            )
            (repo / "Sources" / "App.swift").write_text("// TODO: guard AppleScript quoting\n", encoding="utf-8")

            # Default extract_signals is strict counts-only (zero filenames/excerpts/repo basename)
            default_sig = extract_signals(repo)
            self.assertEqual(default_sig["mode"], "counts_only")
            self.assertNotIn("agent_docs", default_sig)
            self.assertNotIn("repo", default_sig)
            self.assertNotIn("dependency_names", default_sig)
            self.assertEqual(default_sig["counts"]["agent_docs"], 2)
            self.assertEqual(default_sig["counts"]["truncated_docs"], 1)

            sig = extract_signals(repo, client_terms=["DemoBrand"], include_excerpts=True)
            self.assertEqual(sig["mode"], "local_excerpts")
            self.assertIn("local_only_warning", sig)
            self.assertIn("apps/api/AGENTS.md", sig["agent_docs"])
            self.assertEqual(sig["dependency_names"]["Package.resolved"], ["swift-markdown-ui"])
            self.assertEqual(sig["dependency_names"]["Package.swift"], ["SwiftKit"])
            self.assertTrue(any(a["file"] == "Sources/App.swift" for a in sig["code_annotations"]))
            readme_out = sig["agent_docs"]["README.md"]
            self.assertNotIn("box.lan", readme_out)
            self.assertNotIn("node.ts.net", readme_out)
            self.assertNotIn("DemoBrand", readme_out)
            self.assertIn("[TRUNCATED:", readme_out)
            self.assertTrue(sig["agent_docs_meta"]["README.md"]["truncated"])

    def test_dogfood_false_positive_fixes_preserve_security_blocks(self) -> None:
        from ghostspec.scrubber import redact_spans, scrub_structured_json

        # 1. Bare '::' is NOT an IPv6 leak, while all real internal IPv6 addresses stay blocked
        self.assertEqual(scrub_text("Delimiter '::' and split on :: and std::io::Error"), [])
        self.assertEqual(redact_spans("split on :: here"), "split on :: here")
        for bad_v6 in ("::1", "[::]", "fe80::1", "fc00::1", "fd12:3456::1", "fd00:1:2:3:4:5:6::", "::ffff:10.0.0.1", "0::0"):
            findings = scrub_text(f"Reach {bad_v6} directly")
            self.assertTrue(
                any(f["code"] == "INTERNAL_IP_LEAK" for f in findings),
                msg=f"Expected INTERNAL_IP_LEAK for {bad_v6}: {findings}",
            )

        # 2. Numeric LLM token-budget values on count keys allowed; secrets & non-count keys stay blocked
        ok_spec = {
            "acceptance_fixtures": [
                {"given_input": {"tokens": "50", "max_tokens": "4096", "input_tokens": "128000", "token_limit": "9999999"}}
            ]
        }
        self.assertEqual(scrub_structured_json(ok_spec), [])
        for bad_k, bad_v in (
            ("tokens", "ghp_realSecretValue123456"),
            ("tokens", "99999999"),
            ("max_tokens", "abc12345"),
            ("token", "50"),
            ("api_token", "50"),
            ("access_token", "123456"),
            ("otp", "123456"),
            ("pin", "4321"),
            ("tokens", ["123456", "654321"]),
        ):
            bad_spec = {"acceptance_fixtures": [{"given_input": {bad_k: bad_v}}]}
            res = scrub_structured_json(bad_spec)
            self.assertTrue(
                any(f["code"] == "STRUCTURED_SECRET_VALUE" for f in res),
                msg=f"Expected STRUCTURED_SECRET_VALUE for {bad_k}={bad_v}: {res}",
            )
        for anc in ("api_secret", "otp", "pin"):
            nested_secret = {"acceptance_fixtures": [{"given_input": {anc: {"tokens": "50"}}}]}
            self.assertTrue(
                any(f["code"] == "STRUCTURED_SECRET_VALUE" for f in scrub_structured_json(nested_secret)),
                msg=f"Expected STRUCTURED_SECRET_VALUE under ancestor {anc}",
            )

        # 3. Leading-dot filenames like .env.local allowed; real internal hosts stay strictly blocked
        for ok_dot in (".env.local", "Skip .env.local and .env.development.local", "repo/.env.local", "`.env.local`"):
            self.assertEqual(scrub_text(ok_dot), [], msg=ok_dot)
            self.assertEqual(redact_spans(ok_dot), ok_dot, msg=ok_dot)
        for bad_host in ("db.local", "printer.local", "api.internal", "srv.corp"):
            res = scrub_text(f"Connect to {bad_host}")
            self.assertTrue(
                any(f["code"] == "INTERNAL_DOMAIN_LEAK" for f in res),
                msg=f"Expected INTERNAL_DOMAIN_LEAK for {bad_host}: {res}",
            )


if __name__ == "__main__":
    unittest.main()
