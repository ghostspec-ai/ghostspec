"""Local-first creator privacy scrubber and git/repo signal miner."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
import errno
import ipaddress
import json
import math
import os
import re
import selectors
import stat
import subprocess
import sys
import threading
import time
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

from ._fs import is_windows_reparse_or_symlink
from .validator import (
    ANY_URL_RE,
    BARE_DOMAIN_RE,
    BLOCKED_TLDS,
    IPV4_RE,
    IPV6_CANDIDATE_RE,
    SAFE_DISPLAY_SCHEMA_KEYS,
    check_json_budget,
    extract_all_hosts,
    is_allowed_ssrf_doc_literal,
    is_documentation_ip as _is_documentation_ip,
    is_ip_literal,
    is_rfc2606_example,
    load_json_strict,
    read_bounded,
)

# Redact entire multiline PEM & PGP private key blocks (including unterminated blocks!)
PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
PGP_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?(?:-----END PGP PRIVATE KEY BLOCK-----|$)"
)

SECRET_PATTERNS = [
    (PEM_PRIVATE_KEY_RE, "PEM Private Key"),
    (PGP_PRIVATE_KEY_RE, "PGP Private Key"),
    (re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"(?i)(?<![A-Za-z0-9])aws[_-]?secret[_-]?(?:access[_-]?)?key(?![A-Za-z0-9])['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"), "AWS Secret Access Key"),
    (re.compile(r"(?<![A-Za-z0-9])(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    (re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{22,}\b"), "GitHub fine-grained PAT"),
    (re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}\b"), "GitLab personal access token"),
    (re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}\b"), "npm access token"),
    (re.compile(r"(?<![A-Za-z0-9])(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\b"), "Stripe API key"),
    (re.compile(r"(?<![A-Za-z0-9])sk-(proj-|ant-)?[A-Za-z0-9_-]{24,}\b"), "LLM provider API key (sk-...)"),
    (re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{16,}\b"), "Slack token"),
    (re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}\b"), "JWT token"),
    (re.compile(r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic)\s+[A-Za-z0-9_/+=-]{12,}"), "Authorization credential header"),
    (
        re.compile(
            r"(?i)[a-z][a-z0-9+.-]{1,24}://[^\s/@:]*:[^\s/@]+@[^\s/]+"
        ),
        "Credential-bearing URL",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:[a-z0-9_-]{0,24}[_-])?(?:api[_-]?key|secret|token|password|passwd|auth[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|private[_-]?key|webhook[_-]?key)(?![A-Za-z0-9])['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9_/+=-]{16,}['\"]?"
        ),
        "Hardcoded credential assignment",
    ),
    (
        re.compile(r"(?i)(?<![A-Za-z0-9])key(?![A-Za-z0-9])['\"]?\s*[:=]\s*['\"]?[0-9a-fA-F]{32,}['\"]?"),
        "Hardcoded hex key assignment",
    ),
]

IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b", re.IGNORECASE)
SPACED_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[ \t\u00a0-]+[A-Z0-9]{1,4}){3,9})\b", re.IGNORECASE)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
HIGH_ENTROPY_RE = re.compile(r"(?<![A-Za-z0-9_/+=-])[A-Za-z0-9_/+=-]{24,120}(?![A-Za-z0-9_/+=-])")
SYNTHETIC_IBAN_PREFIXES = ("NL00BANK", "XX00", "DE00BANK", "GB00BANK")
_HEX_SECRET_VALUE_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_KEY_FIELD_RE = re.compile(r"(?i)(?:^|[_-])key$")

# Explicit delimited synthetic placeholder prefixes allowed in fixture credential fields
SYNTHETIC_FIXTURE_PREFIXES = (
    "demo_", "demo-", "test_", "test-", "fake_", "fake-", "example_", "example-",
    "placeholder_", "placeholder-", "dummy_", "dummy-", "synthetic_", "synthetic-",
    "target_api_token_", "wrong_", "wrong-", "configured_test_", "mock_", "mock-",
)
_SYNTHETIC_EXACT_LITERALS = frozenset({"demo", "example", "placeholder", "wrong"})

PII_PATTERNS = [
    (re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"), "Email address"),
    (re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"), "Local user home path"),
    (re.compile(r"\barn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s\"']+"), "AWS ARN with account ID"),
]

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret|(?:^|[_-])(?:otp|totp|pin|passcode)(?:$|[_-]))"
)
_TOKEN_COUNT_KEY_RE = re.compile(
    r"(?i)^(?:(?:max|min|total|input|output|prompt|completion|context|budget|used|remaining|cached)[_-])?tokens(?:[_-](?:limit|budget|count|used|max|min))?$|^token[_-](?:limit|budget|count|max|min)$"
)
_NUMERIC_TOKEN_BUDGET_RE = re.compile(r"^\d{1,7}$", re.ASCII)
PRIVATE_HOST_SUFFIXES = (".ts.net",)


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_private_or_cgnat_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if _is_documentation_ip(ip_str):
            return False
        check_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip
        return check_ip.is_private or check_ip.is_loopback or check_ip.is_link_local or (check_ip.version == 4 and check_ip in _CGNAT_NET)
    except ValueError:
        return False


def is_internal_hostname(host: str) -> bool:
    h = host.lower().rstrip(".")
    return h.rsplit(".", 1)[-1] in BLOCKED_TLDS or any(h.endswith(sfx) for sfx in PRIVATE_HOST_SUFFIXES)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_short_term_boundary(text: str, s: int, e: int) -> bool:
    start_ok = s == 0 or (not text[s - 1].isalpha()) or (text[s - 1].islower() and text[s].isupper())
    end_ok = (
        e == len(text)
        or (not text[e].isalpha())
        or (text[e - 1].islower() and text[e].isupper())
        or (text[e - 1].isupper() and text[e].isupper() and e + 1 < len(text) and text[e + 1].islower())
    )
    return start_ok and end_ok


def _has_client_term(term: str, text: str) -> bool:
    """Match >=6-char terms as case-insensitive substrings (catches all-lowercase compounds like
    DemoBrandTablet / janedoe); match <6-char terms on non-letter, digit, CamelCase, or
    acronym-to-CamelCase boundaries (catches iTerm2, iterm2_applescript, ACMEClient, acme_api
    without matching 'Card' in 'discard')."""
    if len(term) >= 6:
        return re.search(re.escape(term), text, re.IGNORECASE) is not None
    for m in re.finditer(re.escape(term), text, re.IGNORECASE):
        if _is_short_term_boundary(text, m.start(), m.end()):
            return True
    return False


def _redact_client_term(term: str, text: str) -> str:
    if len(term) >= 6:
        return re.sub(re.escape(term), "[REDACTED:CLIENT_TERM]", text, flags=re.IGNORECASE)
    def repl(m: re.Match[str]) -> str:
        return "[REDACTED:CLIENT_TERM]" if _is_short_term_boundary(text, m.start(), m.end()) else m.group(0)
    return re.sub(re.escape(term), repl, text, flags=re.IGNORECASE)


def _is_private_ipv6_match(m: re.Match[str]) -> str | None:
    cand = (m.group(1) or m.group(0)).strip("[]")
    if cand == "::" and not m.group(1):
        return None
    if is_ip_literal(cand) and ipaddress.ip_address(cand).version == 6 and is_private_or_cgnat_ip(cand):
        return cand
    return None


def _internal_url_host(raw_url: str) -> str:
    try:
        host = (urllib.parse.urlsplit(raw_url).hostname or "").lower()
    except ValueError:
        return ""
    return host if (host and is_internal_hostname(host)) else ""


def _iban_mod97_valid(tok: str) -> bool:
    rearranged = (tok[4:] + tok[:4]).upper()
    rem = 0
    for ch in rearranged:
        if ch.isdigit():
            rem = (rem * 10 + (ord(ch) - 48)) % 97
        elif "A" <= ch <= "Z":
            rem = (rem * 100 + (ord(ch) - 55)) % 97
        else:
            return False
    return rem == 1


def _is_real_iban_candidate(tok: str) -> bool:
    if tok.upper().startswith(SYNTHETIC_IBAN_PREFIXES):
        return False
    if sum(ch.isdigit() for ch in tok[4:]) < 4:
        return False
    return tok.isupper() or tok.islower() or _iban_mod97_valid(tok)


def _extract_spaced_iban_prefix(tok: str) -> str | None:
    chunks = re.split(r"([ \t\u00a0-]+)", tok)
    groups = chunks[0::2]
    for end in range(len(groups), 3, -1):
        compact = "".join(groups[:end])
        if not (15 <= len(compact) <= 34):
            continue
        if compact.upper().startswith(SYNTHETIC_IBAN_PREFIXES):
            return None
        if sum(ch.isdigit() for ch in compact[4:]) < 4:
            continue
        if _iban_mod97_valid(compact):
            return "".join(chunks[: 2 * end - 1])
    return None


def _is_high_entropy_token(tok: str) -> bool:
    return (
        any(c.isdigit() for c in tok)
        and any(c.islower() for c in tok)
        and any(c.isupper() for c in tok)
        and shannon_entropy(tok) >= 4.5
    )


def scrub_text(
    text: str,
    client_terms: list[str] | None = None,
    path: str = "$",
    *,
    schema_path: str | None = None,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    client_terms = [t.strip() for t in (client_terms or []) if t.strip()]
    in_sec_invariants = (schema_path if schema_path is not None else path).startswith("$.security_invariants")

    def add(code: str, msg: str, severity: str = "BLOCK") -> None:
        findings.append({"severity": severity, "code": code, "path": path, "message": msg})

    for pat, label in SECRET_PATTERNS:
        for m in pat.finditer(text):
            add("SECRET_LEAK", f"Possible {label} near offset {m.start()}.")
    for m in IBAN_RE.finditer(text):
        if _is_real_iban_candidate(m.group(1)):
            add("IBAN_LEAK", f"Possible real IBAN near offset {m.start()}.")
    for m in SPACED_IBAN_RE.finditer(text):
        if _extract_spaced_iban_prefix(m.group(1)) is not None:
            add("IBAN_LEAK", f"Possible real IBAN near offset {m.start()}.")
    for m in IPV4_RE.finditer(text):
        ip = m.group(0)
        if not (in_sec_invariants and is_allowed_ssrf_doc_literal(text, m.start(), m.end(), ip)) and is_private_or_cgnat_ip(ip):
            add("INTERNAL_IP_LEAK", f"Private/LAN IPv4 address near offset {m.start()}.")
    for m6 in IPV6_CANDIDATE_RE.finditer(text):
        cand = _is_private_ipv6_match(m6)
        if cand and not (in_sec_invariants and is_allowed_ssrf_doc_literal(text, m6.start(), m6.end(), cand)):
            add("INTERNAL_IP_LEAK", f"Private/LAN IPv6 address near offset {m6.start()}.")
    for m in ANY_URL_RE.finditer(text):
        if _internal_url_host(m.group(0)):
            add("INTERNAL_DOMAIN_LEAK", f"Internal URL host near offset {m.start()}.")
    for m in BARE_DOMAIN_RE.finditer(text):
        if is_internal_hostname(m.group(1)):
            add("INTERNAL_DOMAIN_LEAK", f"Internal domain near offset {m.start()}.")
    for m in UUID_RE.finditer(text):
        add("UUID_IDENTIFIER", f"UUID near offset {m.start()} — verify synthetic.", severity="WARN")
    for m in HIGH_ENTROPY_RE.finditer(text):
        if _is_high_entropy_token(m.group(0)):
            add("HIGH_ENTROPY_TOKEN", f"High-entropy token near offset {m.start()}.", severity="WARN")
    for pat, label in PII_PATTERNS:
        for m in pat.finditer(text):
            if label == "Email address" and is_rfc2606_example(m.group(1)):
                continue
            add("PII_OR_ENV_LEAK", f"{label} near offset {m.start()}.")
    for term_idx, term in enumerate(client_terms):
        if _has_client_term(term, text):
            add("CLIENT_TERM_LEAK", f"Supplied client/internal term #{term_idx + 1} matched.")
    return findings


_SYNTHETIC_PLACEHOLDER_RE = re.compile(r"^[a-z0-9._-]{4,64}$", re.ASCII)


def is_explicit_synthetic_value(val: str) -> bool:
    """Accept only tightly specified lowercase synthetic placeholders (delimited prefix + non-empty suffix, or exact literal)."""
    raw = val.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if raw in _SYNTHETIC_EXACT_LITERALS:
        return True
    if _SYNTHETIC_PLACEHOLDER_RE.fullmatch(raw) is None:
        return False
    matched_prefix = next((p for p in SYNTHETIC_FIXTURE_PREFIXES if raw.startswith(p)), None)
    if matched_prefix is None or len(raw) <= len(matched_prefix):
        return False
    # Reject raw 32+ char hex secret blobs or very high-entropy tokens disguised behind a synthetic prefix
    if re.search(r"[0-9a-f]{32,}", raw, re.IGNORECASE) or shannon_entropy(raw) >= 4.5:
        return False
    return not any(pat.search(raw) for pat, _ in SECRET_PATTERNS)


_SAFE_DISPLAY_SCHEMA_KEYS = SAFE_DISPLAY_SCHEMA_KEYS


def scrub_structured_json(spec: Any, client_terms: list[str] | None = None) -> list[dict[str, str]]:
    """Scrub decoded JSON keys/values using safe display paths; preserves credential-field context into nested containers."""
    findings: list[dict[str, str]] = []

    def walk(
        obj: Any,
        schema_path: str = "$",
        display_path: str = "$",
        in_sensitive: bool = False,
        in_token_count: bool = False,
        in_key_field: bool = False,
    ) -> None:
        if isinstance(obj, dict):
            for k_idx, (k, v) in enumerate(obj.items()):
                val_schema = f"{schema_path}.{k}"
                val_display = f"{display_path}.{k}" if k in _SAFE_DISPLAY_SCHEMA_KEYS else f"{display_path}[key#{k_idx}]"
                findings.extend(scrub_text(k, client_terms, path=f"{display_path}.<key#{k_idx}>", schema_path=val_schema))
                key_is_token_count = (not in_sensitive) and bool(_TOKEN_COUNT_KEY_RE.fullmatch(k))
                walk(
                    v,
                    val_schema,
                    val_display,
                    in_sensitive or bool(SENSITIVE_KEY_RE.search(k)),
                    key_is_token_count,
                    bool(_KEY_FIELD_RE.search(k)),
                )
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                walk(item, f"{schema_path}[{i}]", f"{display_path}[{i}]", in_sensitive, False, False)
        elif isinstance(obj, str):
            stripped = obj.strip()
            if in_sensitive and not (in_token_count and _NUMERIC_TOKEN_BUDGET_RE.fullmatch(stripped)):
                in_fix = schema_path.startswith("$.acceptance_fixtures")
                bad_leaf = (bool(stripped) and not is_explicit_synthetic_value(obj)) if in_fix else (len(obj) >= 8)
                if bad_leaf:
                    findings.append({
                        "severity": "BLOCK",
                        "code": "STRUCTURED_SECRET_VALUE",
                        "path": display_path,
                        "message": (
                            f"Credential-like field at {display_path} has non-synthetic value "
                            "(use explicit synthetic prefix like example-*, test-*, synthetic-*, mock-*)."
                        ),
                    })
            elif in_key_field and _HEX_SECRET_VALUE_RE.fullmatch(stripped):
                findings.append({
                    "severity": "BLOCK",
                    "code": "STRUCTURED_SECRET_VALUE",
                    "path": display_path,
                    "message": (
                        f"Key-like field at {display_path} has 32+ hex character value "
                        "(use explicit synthetic prefix like example-*, test-*, synthetic-*, mock-*)."
                    ),
                })
            findings.extend(scrub_text(obj, client_terms, path=display_path, schema_path=schema_path))

    walk(spec)
    return findings


_AUDIT_VALID_PROTOCOLS = frozenset({"http", "https", "unix_socket", "stdio"})
_AUDIT_VALID_ECOSYSTEMS = frozenset({
    "npm", "pypi", "cargo", "go", "rubygems", "maven", "nuget", "composer", "homebrew", "spm", "system_cli",
})


def _safe_audit_enum(val: Any, allowed: frozenset[str]) -> str:
    if isinstance(val, str) and val in allowed:
        return val
    return "[INVALID]"


def _safe_audit_str(val: Any, client_terms: list[str] | None) -> str:
    if not isinstance(val, str):
        return "[NON_STRING]"
    return redact_spans(val, client_terms)


_FCHDIR_EXEC_SNIPPET = (
    "import os, sys; fd=int(sys.argv[1]); os.fchdir(fd); os.close(fd); os.execvp(sys.argv[2], sys.argv[2:])"
)


_GIT_HARDEN_FLAGS = (
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.allow=never",
    "-c", "protocol.ext.allow=never",
)


def _harden_git_argv(argv: list[str]) -> list[str]:
    """Disable repo-controlled git hooks, fsmonitor daemons, promisor fetches, and transport protocols."""
    if not argv:
        return argv
    return [argv[0], *_GIT_HARDEN_FLAGS, *argv[1:]]


def _run_git_bounded(
    argv: list[str],
    env: dict[str, str],
    *,
    max_bytes: int,
    timeout_s: float,
    root_fd: int | None = None,
) -> tuple[bytes, bool]:
    """Run git command bound to pinned `root_fd` via post-exec fchdir (zero preexec_fn fork deadlock)."""
    incomplete = False
    safe_env = dict(env)
    safe_env["GIT_NO_LAZY_FETCH"] = "1"
    safe_env["GIT_ALLOW_PROTOCOL"] = "none"
    popen_kw: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
        "env": safe_env,
    }
    safe_argv = _harden_git_argv(argv)
    launch_argv = safe_argv
    if root_fd is not None:
        popen_kw["pass_fds"] = (root_fd,)
        launch_argv = [sys.executable, "-I", "-c", _FCHDIR_EXEC_SNIPPET, str(root_fd), *safe_argv]
    try:
        proc = subprocess.Popen(launch_argv, **popen_kw)
    except Exception:
        return b"", True
    assert proc.stdout is not None
    deadline = time.monotonic() + timeout_s
    chunks: list[bytes] = []
    total = 0
    fd = proc.stdout.fileno()
    sel = selectors.DefaultSelector()
    try:
        os.set_blocking(fd, False)
        sel.register(fd, selectors.EVENT_READ)
        while total <= max_bytes:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                incomplete = True
                proc.kill()
                break
            events = sel.select(timeout=min(0.25, rem))
            if not events:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(fd, min(16_384, (max_bytes + 1) - total))
            except BlockingIOError:
                continue
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            incomplete = True
            proc.kill()
    except Exception:
        incomplete = True
        with contextlib.suppress(OSError):
            proc.kill()
    finally:
        with contextlib.suppress(Exception):
            sel.close()
        with contextlib.suppress(OSError):
            proc.stdout.close()
        try:
            proc.wait(timeout=max(0.2, min(2.0, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=2)
            incomplete = True
        except Exception:
            incomplete = True
    if proc.returncode != 0:
        incomplete = True
    return b"".join(chunks)[:max_bytes], incomplete


def scrub_file(path: str | Path, client_terms: list[str] | None = None) -> dict[str, Any]:
    path = Path(path)
    try:
        raw, exceeded = read_bounded(str(path), max_bytes=2_097_152)
    except OSError as exc:
        return {
            "file": str(path), "status": "IO_ERROR", "block_count": 1, "warn_count": 0,
            "findings": [{"severity": "BLOCK", "code": "IO_ERROR", "path": "$", "message": str(exc)}],
            "privacy_audit_card": {},
        }
    if exceeded:
        return {
            "file": str(path), "status": "LEAKS_DETECTED", "block_count": 1, "warn_count": 0,
            "findings": [{"severity": "BLOCK", "code": "FILE_TOO_LARGE", "path": "$", "message": "File exceeds 2 MiB scrub limit."}],
            "privacy_audit_card": {},
        }
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {
            "file": str(path), "status": "LEAKS_DETECTED", "block_count": 1, "warn_count": 0,
            "findings": [{"severity": "BLOCK", "code": "INVALID_UTF8", "path": "$", "message": str(exc)}],
            "privacy_audit_card": {},
        }

    audit_summary: dict[str, Any] = {}
    parsed_spec: Any = None
    is_json = False
    try:
        parsed_spec = load_json_strict(text)
        check_json_budget(parsed_spec)
        is_json = True
    except (json.JSONDecodeError, ValueError, RecursionError):
        is_json = False

    if is_json:
        findings = scrub_structured_json(parsed_spec, client_terms)
        # Build Privacy Audit Card in an isolated block; redact sensitive hosts/terms so CLI/JSON never leaks them
        try:
            if isinstance(parsed_spec, dict) and isinstance(parsed_spec.get("manifest"), dict):
                m = parsed_spec["manifest"]
                audit_summary = {
                    "manifest_domains": [
                        _safe_audit_str(d.get("domain"), client_terms)
                        for d in (m.get("external_domains") or [])
                        if isinstance(d, dict) and isinstance(d.get("domain"), str)
                    ],
                    "manifest_local_services": [
                        f"{_safe_audit_str(s.get('id'), client_terms)} ({_safe_audit_enum(s.get('protocol'), _AUDIT_VALID_PROTOCOLS)})"
                        for s in (m.get("local_services") or [])
                        if isinstance(s, dict)
                    ],
                    "all_hosts_found": [redact_spans(h, client_terms) for h in extract_all_hosts(parsed_spec)],
                    "manifest_packages": [
                        f"{_safe_audit_enum(p.get('ecosystem'), _AUDIT_VALID_ECOSYSTEMS)}:{_safe_audit_str(p.get('name'), client_terms)}"
                        for p in (m.get("reference_packages") or [])
                        if isinstance(p, dict)
                    ],
                    "manifest_env_vars": [
                        _safe_audit_str(e.get("name"), client_terms)
                        for e in (m.get("env_vars") or [])
                        if isinstance(e, dict)
                    ],
                }
        except Exception:
            findings.append({"severity": "WARN", "code": "AUDIT_CARD_ERROR", "path": "$.manifest", "message": "Could not summarize manifest fields."})
    else:
        findings = scrub_text(text, client_terms, path="$raw")
        if path.suffix.lower() == ".json":
            findings.insert(0, {
                "severity": "BLOCK",
                "code": "MALFORMED_SPEC_JSON",
                "path": "$",
                "message": "Malformed JSON spec (syntax, duplicate key, or structural violation) cannot pass privacy scrub cleanly.",
            })

    blocked = [f for f in findings if f["severity"] == "BLOCK"]
    return {
        "file": str(path),
        "status": "CLEAN" if not blocked else "LEAKS_DETECTED",
        "block_count": len(blocked),
        "warn_count": len(findings) - len(blocked),
        "findings": findings,
        "privacy_audit_card": audit_summary,
    }


def redact_spans(text: str, client_terms: list[str] | None = None) -> str:
    """Redact full multiline PEM blocks, secrets, IBANs, private/CGNAT IPs, internal hostnames, UUIDs, high-entropy tokens, PII, and client terms."""
    out = text
    for pat, label in SECRET_PATTERNS:
        out = pat.sub(f"[REDACTED:{label}]", out)
    out = IBAN_RE.sub(lambda m: "[REDACTED:IBAN]" if _is_real_iban_candidate(m.group(1)) else m.group(1), out)
    def _redact_spaced_iban(m: re.Match[str]) -> str:
        full = m.group(1)
        pref = _extract_spaced_iban_prefix(full)
        if pref is None:
            return full
        return "[REDACTED:IBAN]" + full[len(pref):]

    out = SPACED_IBAN_RE.sub(_redact_spaced_iban, out)
    out = IPV4_RE.sub(lambda m: "[REDACTED:PRIVATE_IP]" if is_private_or_cgnat_ip(m.group(0)) else m.group(0), out)
    out = IPV6_CANDIDATE_RE.sub(lambda m: "[REDACTED:PRIVATE_IPV6]" if _is_private_ipv6_match(m) else m.group(0), out)
    out = ANY_URL_RE.sub(lambda m: "[REDACTED:INTERNAL_URL]" if _internal_url_host(m.group(0)) else m.group(0), out)
    out = BARE_DOMAIN_RE.sub(lambda m: "[REDACTED:INTERNAL_HOST]" if is_internal_hostname(m.group(1)) else m.group(0), out)
    out = UUID_RE.sub("[REDACTED:UUID]", out)
    out = HIGH_ENTROPY_RE.sub(lambda m: "[REDACTED:HIGH_ENTROPY_TOKEN]" if _is_high_entropy_token(m.group(0)) else m.group(0), out)
    for pat, label in PII_PATTERNS:
        if label == "Email address":
            out = pat.sub(lambda m: m.group(0) if is_rfc2606_example(m.group(1)) else "[REDACTED:EMAIL]", out)
        else:
            out = pat.sub(f"[REDACTED:{label}]", out)
    for term in [t.strip() for t in (client_terms or []) if t.strip()]:
        out = _redact_client_term(term, out)
    return out


MAX_EXTRACT_DEPTH = 32
MAX_EXTRACT_READ_BYTES = 16 * 1024 * 1024


def _read_regular_at(dir_fd: int, name: str, max_bytes: int, read_budget: list[int] | None = None) -> tuple[str, int]:
    """Descriptor-pinned regular-file read under `dir_fd` using O_NOFOLLOW|O_NONBLOCK, rejecting hard links."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("Refusing non-regular file during extraction.")
        if st.st_nlink != 1:
            raise OSError(f"Refusing multiply-linked (hard-linked) file during extraction (nlink={st.st_nlink}).")
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            if read_budget is not None:
                rem_budget = MAX_EXTRACT_READ_BYTES - read_budget[0]
                if rem_budget <= 0:
                    raise OverflowError("Extraction aggregate read byte budget exceeded.")
                step = min(16_384, max_bytes - total, rem_budget)
            else:
                step = min(16_384, max_bytes - total)
            chunk = os.read(fd, step)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if read_budget is not None:
                read_budget[0] += len(chunk)
        return b"".join(chunks).decode("utf-8", errors="ignore"), st.st_size
    finally:
        os.close(fd)


def parse_manifest_dep_names(path: Path, *, content: str) -> list[str]:
    if path.name == "package.json":
        pkg = json.loads(content)
        return sorted(set((pkg.get("dependencies") or {}).keys()) | set((pkg.get("devDependencies") or {}).keys()))
    if path.name == "requirements.txt":
        deps = []
        for ln in content.splitlines():
            ln = ln.strip()
            if ln and not ln.startswith(("#", "-")):
                m = re.match(r"^([A-Za-z0-9_.-]+)", ln)
                if m:
                    deps.append(m.group(1))
        return sorted(set(deps))
    if path.name == "pyproject.toml":
        data = tomllib.loads(content)
        proj = data.get("project") or {}
        raw_deps = list(proj.get("dependencies") or [])
        for grp in (proj.get("optional-dependencies") or {}).values():
            if isinstance(grp, list):
                raw_deps.extend(grp)
        deps = []
        for spec_s in raw_deps:
            if isinstance(spec_s, str):
                m = re.match(r"^\s*([A-Za-z0-9_.-]+)", spec_s)
                if m:
                    deps.append(m.group(1))
        return sorted(set(deps))
    if path.name == "go.mod":
        return sorted(set(re.findall(r"^\s*([a-z0-9.-]+/[a-zA-Z0-9._/-]+)\s+v", content, re.M)))
    if path.name == "Cargo.toml":
        data = tomllib.loads(content)
        deps = list((data.get("dependencies") or {}).keys()) + list((data.get("dev-dependencies") or {}).keys())
        return sorted(set(deps))
    if path.name == "Package.resolved":
        data = json.loads(content)
        pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
        deps = []
        for pin in pins:
            if isinstance(pin, dict):
                ident = pin.get("identity") or pin.get("package")
                if isinstance(ident, str) and ident.strip():
                    deps.append(ident.strip())
        return sorted(set(deps))
    if path.name == "Package.swift":
        deps = []
        for m in re.finditer(r'\.package\s*\([^)]*?url\s*:\s*"([^"]+)"', content, re.S):
            parsed_path = urllib.parse.urlsplit(m.group(1)).path.rstrip("/")
            slug = parsed_path.rsplit("/", 1)[-1]
            if slug.endswith(".git"):
                slug = slug[:-4]
            if slug:
                deps.append(slug)
        for m in re.finditer(r'\.package\s*\([^)]*?name\s*:\s*"([^"]+)"', content, re.S):
            deps.append(m.group(1).strip())
        return sorted(set(deps))
    return []


_IGNORED_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".build", ".swiftpm", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".next", ".claude", ".cursor", "target", "coverage",
    "secrets", ".secrets", "private", "credentials",
})
_IGNORED_FILE_PATS = (".env", ".pem", ".key", ".p12", ".sqlite", ".db", ".pyc", ".mcp.json", "settings.local.json", "credentials", "secret")
_IGNORED_DATA_EXTS = frozenset({".csv", ".tsv", ".xlsx", ".xls", ".parquet", ".pdf", ".png", ".jpg", ".jpeg", ".zip", ".tar", ".gz"})
_HIGH_SIGNAL_DOCS = frozenset({"AGENTS.md", "CLAUDE.md", "LEARNINGS.md", "GOTCHAS.md", "RUNBOOK.md"})
_DOC_NAMES = _HIGH_SIGNAL_DOCS | {"README.md"}
_MANIFEST_FILES = frozenset({"package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml", "Package.swift", "Package.resolved"})
_FIXTURE_DIR_NAMES = frozenset({"testdata", "fixtures", "__fixtures__"})
_CODE_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs", ".sh", ".swift"})
_TEST_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".go", ".rs", ".swift"})
_ANN_RE = re.compile(r"(?i)\b(TODO|HACK|FIXME|NOTE|WARNING|GOTCHA|WORKAROUND)\s*:\s*(.+)")
_GIT_GOTCHA_KW_RE = re.compile(r"(?i)\b(fix|workaround|hack|revert|quirk|retry|rate[- ]?limit|edge|bug|avoid|guard|broken|prevent|timeout)\b")
_GIT_ENV = {
    "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "none",
    "LC_ALL": "C.UTF-8",
}
_LOCAL_ONLY_WARNING = "Local extraction artifact — review before sharing; do not commit raw excerpts from private repos."


def _is_ignored_file(fname: str, suffix: str) -> bool:
    low = fname.lower()
    return any(pat in low for pat in _IGNORED_FILE_PATS) or suffix.lower() in _IGNORED_DATA_EXTS


def _is_test_file(rel_s: str, suffix: str) -> bool:
    low = rel_s.lower()
    return ("test" in low or "spec" in low) and suffix in _TEST_EXTS


@dataclass
class _ExtractState:
    deadline: float
    max_walk_entries: int = 50_000
    walk_entries: int = 0
    traversal_truncated: bool = False
    test_files_total: int = 0
    code_annotations_total: int = 0
    doc_count: int = 0
    truncated_doc_count: int = 0
    manifest_count: int = 0
    skipped_count: int = 0
    read_budget: list[int] = field(default_factory=lambda: [0])

    def charge_walk(self) -> bool:
        self.walk_entries += 1
        if self.walk_entries > self.max_walk_entries or time.monotonic() > self.deadline:
            self.traversal_truncated = True
            return False
        return True

    def check_excerpt_budget(self) -> bool:
        if time.monotonic() > self.deadline or self.read_budget[0] >= MAX_EXTRACT_READ_BYTES:
            self.traversal_truncated = True
            return False
        return True

    def read_excerpt(self, dir_fd: int, name: str, max_bytes: int) -> tuple[str | None, bool]:
        try:
            txt, _ = _read_regular_at(dir_fd, name, max_bytes, self.read_budget)
            return txt, False
        except OverflowError:
            self.traversal_truncated = True
            return None, True
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                self.traversal_truncated = True
                return None, True
        except Exception:
            pass
        return None, False


def _record_agent_doc(
    signals: dict[str, Any],
    state: _ExtractState,
    red_rel: str,
    raw_doc: str,
    cap: int,
    client_terms: list[str] | None,
) -> None:
    """Redact BEFORE truncating so secrets beyond `cap` never leak via metadata or boundary slices."""
    redacted = redact_spans(raw_doc, client_terms)
    truncated = len(redacted) > cap
    if truncated:
        state.truncated_doc_count += 1
    signals["agent_docs_meta"][red_rel] = {
        "total_chars": len(redacted),
        "truncated": truncated,
        "cap_chars": cap,
    }
    signals["agent_docs"][red_rel] = (
        f"{redacted[:cap]}\n... [TRUNCATED: {len(redacted) - cap} chars omitted]"
        if truncated
        else redacted
    )


def _collect_git_gotcha_commits(
    root_fd: int,
    bounded_commits: int,
    client_terms: list[str] | None,
    signals: dict[str, Any],
) -> bool:
    raw_git, git_inc = _run_git_bounded(
        ["git", "-c", "core.pager=cat", "log", f"-n{bounded_commits}", "--no-notes", "--no-show-signature", "--pretty=format:%h|%s"],
        _GIT_ENV,
        max_bytes=131_072,
        timeout_s=10.0,
        root_fd=root_fd,
    )
    if raw_git:
        for line in raw_git.decode("utf-8", errors="ignore").splitlines():
            if "|" in line:
                sha, subj = line.split("|", 1)
                if _GIT_GOTCHA_KW_RE.search(subj):
                    signals["git_gotcha_commits"].append({"sha": sha, "subject": redact_spans(subj, client_terms)[:180]})
    return git_inc


def _walk_pinned(
    rel_dir: Path,
    cur_fd: int,
    depth: int,
    state: _ExtractState,
    signals: dict[str, Any] | None,
    client_terms: list[str] | None,
) -> None:
    """Descriptor-pinned directory walk; opens directories only (never regular files) when `signals is None`."""
    if state.traversal_truncated:
        return
    if depth > MAX_EXTRACT_DEPTH:
        state.traversal_truncated = True
        return
    child_dir_names: list[str] = []
    child_files: list[tuple[str, int]] = []
    try:
        with os.scandir(cur_fd) as it:
            for ent in it:
                if not state.charge_walk():
                    break
                try:
                    st_e = os.lstat(ent.name, dir_fd=cur_fd)
                except OSError:
                    state.skipped_count += 1
                    continue
                if stat.S_ISLNK(st_e.st_mode):
                    state.skipped_count += 1
                elif stat.S_ISDIR(st_e.st_mode):
                    if ent.name in _IGNORED_DIRS or ent.name.lower() in _IGNORED_DIRS:
                        state.skipped_count += 1
                    else:
                        child_dir_names.append(ent.name)
                elif stat.S_ISREG(st_e.st_mode) and st_e.st_nlink == 1:
                    child_files.append((ent.name, st_e.st_size))
                else:
                    state.skipped_count += 1
    except OSError:
        state.traversal_truncated = True
        return
    if state.traversal_truncated:
        return

    for fname, fsize in sorted(child_files):
        if signals is None:
            if time.monotonic() > state.deadline:
                state.traversal_truncated = True
                return
        elif not state.check_excerpt_budget():
            return
        rel = rel_dir / fname
        suffix = Path(fname).suffix
        if _is_ignored_file(fname, suffix):
            state.skipped_count += 1
            continue
        rel_s = str(rel)
        in_fixture_dir = any(part.lower() in _FIXTURE_DIR_NAMES for part in rel.parts[:-1])
        red_rel = "" if signals is None else redact_spans(rel_s, client_terms)
        if _is_test_file(rel_s, suffix):
            state.test_files_total += 1
            if signals is not None and len(signals["test_files"]) < 50:
                signals["test_files"].append(red_rel)
        if fname in _MANIFEST_FILES and not in_fixture_dir:
            state.manifest_count += 1
            if signals is not None:
                m_txt, hit_limit = state.read_excerpt(cur_fd, fname, 65_536)
                if hit_limit:
                    return
                if m_txt is not None:
                    with contextlib.suppress(Exception):
                        deps = parse_manifest_dep_names(Path(fname), content=m_txt)
                        if deps:
                            signals["dependency_names"][red_rel] = [redact_spans(d, client_terms) for d in deps]
        if fname in _DOC_NAMES and len(rel.parts) <= 3 and not in_fixture_dir:
            state.doc_count += 1
            cap = 12_000 if fname in _HIGH_SIGNAL_DOCS else 4_000
            if signals is None:
                if fsize > cap:
                    state.truncated_doc_count += 1
            else:
                raw_doc, hit_limit = state.read_excerpt(cur_fd, fname, 131_072)
                if hit_limit:
                    return
                if raw_doc is not None:
                    _record_agent_doc(signals, state, red_rel, raw_doc, cap, client_terms)
        if signals is not None and suffix in _CODE_EXTS and not in_fixture_dir:
            try:
                st_c = os.lstat(fname, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in {errno.EMFILE, errno.ENFILE}:
                    state.traversal_truncated = True
                    return
                continue
            if stat.S_ISREG(st_c.st_mode) and st_c.st_nlink == 1 and st_c.st_size < 150_000:
                code_txt, hit_limit = state.read_excerpt(cur_fd, fname, 150_000)
                if hit_limit:
                    return
                if code_txt is not None:
                    for lineno, line in enumerate(code_txt.splitlines(), 1):
                        m = _ANN_RE.search(line)
                        if m and len(m.group(2).strip()) >= 5:
                            state.code_annotations_total += 1
                            if len(signals["code_annotations"]) < 50:
                                signals["code_annotations"].append({
                                    "file": red_rel,
                                    "line": lineno,
                                    "tag": m.group(1).upper(),
                                    "text": redact_spans(m.group(2).strip(), client_terms)[:180],
                                })

    for d_name in sorted(child_dir_names):
        if state.traversal_truncated:
            return
        try:
            sub_fd = os.open(d_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                state.traversal_truncated = True
                return
            state.skipped_count += 1
            continue
        try:
            _walk_pinned(rel_dir / d_name, sub_fd, depth + 1, state, signals, client_terms)
        finally:
            os.close(sub_fd)


def _extract_claude_rules(
    root_fd: int,
    git_status: str,
    state: _ExtractState,
    signals: dict[str, Any] | None,
    client_terms: list[str] | None,
) -> bool:
    git_inc = False
    tracked_rules: set[str] | None = None
    if signals is not None:
        if git_status == "indeterminate":
            tracked_rules = set()
        elif git_status == "git":
            tracked_rules = set()
            raw_ls, ls_inc = _run_git_bounded(
                ["git", "ls-files", "-z", "--", ".claude/rules"],
                _GIT_ENV,
                max_bytes=65_536,
                timeout_s=5.0,
                root_fd=root_fd,
            )
            if ls_inc:
                git_inc = True
            else:
                tracked_rules = {part.decode("utf-8", errors="surrogateescape") for part in raw_ls.split(b"\x00") if part}

    rules_fd: int | None = None
    try:
        c_fd = os.open(".claude", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        try:
            rules_fd = os.open("rules", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=c_fd)
        finally:
            os.close(c_fd)
    except OSError as exc:
        if exc.errno in {errno.EMFILE, errno.ENFILE}:
            state.traversal_truncated = True
        return git_inc

    try:
        rule_names: list[str] = []
        try:
            with os.scandir(rules_fd) as it:
                for ent in it:
                    if not state.charge_walk():
                        break
                    rule_names.append(ent.name)
        except OSError:
            state.traversal_truncated = True
            return git_inc
        for rname in sorted(rule_names):
            if signals is None:
                if time.monotonic() > state.deadline:
                    state.traversal_truncated = True
                    break
            elif not state.check_excerpt_budget():
                break
            if Path(rname).suffix.lower() != ".md":
                continue
            if signals is None:
                try:
                    st_r = os.lstat(rname, dir_fd=rules_fd)
                except OSError:
                    continue
                if not stat.S_ISREG(st_r.st_mode) or st_r.st_nlink != 1:
                    continue
                state.doc_count += 1
                if st_r.st_size > 12_000:
                    state.truncated_doc_count += 1
                continue
            rel_s = f".claude/rules/{rname}"
            if tracked_rules is not None and rel_s not in tracked_rules:
                continue
            raw_doc, hit_limit = state.read_excerpt(rules_fd, rname, 131_072)
            if hit_limit:
                break
            if raw_doc is None:
                continue
            state.doc_count += 1
            _record_agent_doc(signals, state, redact_spans(rel_s, client_terms), raw_doc, 12_000, client_terms)
    finally:
        os.close(rules_fd)
    return git_inc


def _is_within_dir(candidate: Path, base: Path) -> bool:
    try:
        candidate.relative_to(base)
        return True
    except ValueError:
        return False


def _find_trusted_windows_git(repo_root: Path) -> Path | None:
    """Resolve `git.exe` strictly from absolute, non-reparse PATH directories outside CWD and `repo_root`.

    Prevents executing a repo-planted `git.exe`, `git.bat`, `git.cmd`, or `git.com` from CWD/repo_root.
    """
    raw_path = os.environ.get("PATH", "")
    try:
        cwd_resolved = Path.cwd().resolve()
    except OSError:
        cwd_resolved = None
    repo_resolved = repo_root.resolve()
    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned or not os.path.isabs(cleaned):
            continue
        pdir = Path(cleaned)
        try:
            st_d = os.lstat(pdir)
            if is_windows_reparse_or_symlink(st_d) or not stat.S_ISDIR(st_d.st_mode):
                continue
            resolved_dir = pdir.resolve()
        except OSError:
            continue
        if _is_within_dir(resolved_dir, repo_resolved):
            continue
        if cwd_resolved is not None and _is_within_dir(resolved_dir, cwd_resolved):
            continue
        cand = resolved_dir / "git.exe"
        try:
            st_f = os.lstat(cand)
        except OSError:
            continue
        if not is_windows_reparse_or_symlink(st_f) and stat.S_ISREG(st_f.st_mode):
            return cand
    return None


def _run_git_bounded_windows(
    argv: list[str],
    *,
    max_bytes: int,
    timeout_s: float,
    cwd: Path,
) -> tuple[bytes, bool]:
    """Windows bounded git runner using verified git.exe, trimmed PATH, cwd, and non-blocking pipe teardown."""
    git_exe = _find_trusted_windows_git(cwd)
    if git_exe is None:
        return b"", True
    win_env: dict[str, str] = {
        "PATH": str(git_exe.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "none",
        "LC_ALL": "C.UTF-8",
    }
    for key in ("SystemRoot", "COMSPEC", "TEMP", "TMP"):
        val = os.environ.get(key)
        if val:
            win_env[key] = val
    launch_argv = _harden_git_argv([str(git_exe), *argv[1:]])
    try:
        proc = subprocess.Popen(
            launch_argv,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=win_env,
        )
    except Exception:
        return b"", True
    assert proc.stdout is not None
    pipe_fd = proc.stdout.fileno()
    chunks: list[bytes] = []
    overflow = False

    def _reader() -> None:
        nonlocal overflow
        total = 0
        try:
            while total <= max_bytes:
                chunk = os.read(pipe_fd, min(16_384, (max_bytes + 1) - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > max_bytes:
                overflow = True
                with contextlib.suppress(OSError):
                    proc.kill()
        except Exception:
            overflow = True

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    incomplete = False
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        incomplete = True
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=2)
    t.join(timeout=2.0)
    if not t.is_alive():
        with contextlib.suppress(OSError):
            proc.stdout.close()
    else:
        incomplete = True
    if overflow or proc.returncode != 0:
        incomplete = True
    return b"".join(chunks)[:max_bytes], incomplete


def _read_regular_windows(file_path: Path, max_bytes: int, read_budget: list[int] | None = None) -> tuple[str, int]:
    """Windows bounded regular-file read rejecting symlinks, junctions/reparse points, and hard links."""
    st_l = os.lstat(file_path)
    if is_windows_reparse_or_symlink(st_l) or not stat.S_ISREG(st_l.st_mode):
        raise OSError("Refusing symlink, junction, or non-regular file during extraction.")
    if st_l.st_nlink != 1:
        raise OSError(f"Refusing multiply-linked (hard-linked) file during extraction (nlink={st_l.st_nlink}).")
    fd = os.open(str(file_path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OSError("Refusing non-regular or hard-linked file during extraction.")
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            if read_budget is not None:
                rem_budget = MAX_EXTRACT_READ_BYTES - read_budget[0]
                if rem_budget <= 0:
                    raise OverflowError("Extraction aggregate read byte budget exceeded.")
                step = min(16_384, max_bytes - total, rem_budget)
            else:
                step = min(16_384, max_bytes - total)
            chunk = os.read(fd, step)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if read_budget is not None:
                read_budget[0] += len(chunk)
        return b"".join(chunks).decode("utf-8", errors="ignore"), st.st_size
    finally:
        os.close(fd)


def _walk_windows(
    repo_root: Path,
    rel_dir: Path,
    depth: int,
    state: _ExtractState,
    signals: dict[str, Any] | None,
    client_terms: list[str] | None,
) -> None:
    """Windows path-based directory walk with identical pruning, reparse-point rejection, and counts-only guarantees."""
    if state.traversal_truncated:
        return
    if depth > MAX_EXTRACT_DEPTH:
        state.traversal_truncated = True
        return
    cur_dir = repo_root / rel_dir if rel_dir.parts else repo_root
    child_dir_names: list[str] = []
    child_files: list[tuple[str, int]] = []
    try:
        with os.scandir(cur_dir) as it:
            for ent in it:
                if not state.charge_walk():
                    break
                try:
                    st_e = os.lstat(ent.path)
                except OSError:
                    state.skipped_count += 1
                    continue
                if is_windows_reparse_or_symlink(st_e):
                    state.skipped_count += 1
                elif stat.S_ISDIR(st_e.st_mode):
                    if ent.name in _IGNORED_DIRS or ent.name.lower() in _IGNORED_DIRS:
                        state.skipped_count += 1
                    else:
                        child_dir_names.append(ent.name)
                elif stat.S_ISREG(st_e.st_mode) and st_e.st_nlink == 1:
                    child_files.append((ent.name, st_e.st_size))
                else:
                    state.skipped_count += 1
    except OSError:
        state.traversal_truncated = True
        return
    if state.traversal_truncated:
        return

    def _read_win(fpath: Path, cap_bytes: int) -> tuple[str | None, bool]:
        try:
            txt, _ = _read_regular_windows(fpath, cap_bytes, state.read_budget)
            return txt, False
        except OverflowError:
            state.traversal_truncated = True
            return None, True
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                state.traversal_truncated = True
                return None, True
        except Exception:
            pass
        return None, False

    for fname, fsize in sorted(child_files):
        if signals is None:
            if time.monotonic() > state.deadline:
                state.traversal_truncated = True
                return
        elif not state.check_excerpt_budget():
            return
        rel = rel_dir / fname
        suffix = Path(fname).suffix
        if _is_ignored_file(fname, suffix):
            state.skipped_count += 1
            continue
        rel_s = rel.as_posix()
        fpath = cur_dir / fname
        in_fixture_dir = any(part.lower() in _FIXTURE_DIR_NAMES for part in rel.parts[:-1])
        red_rel = "" if signals is None else redact_spans(rel_s, client_terms)
        if _is_test_file(rel_s, suffix):
            state.test_files_total += 1
            if signals is not None and len(signals["test_files"]) < 50:
                signals["test_files"].append(red_rel)
        if fname in _MANIFEST_FILES and not in_fixture_dir:
            state.manifest_count += 1
            if signals is not None:
                m_txt, hit_limit = _read_win(fpath, 65_536)
                if hit_limit:
                    return
                if m_txt is not None:
                    with contextlib.suppress(Exception):
                        deps = parse_manifest_dep_names(Path(fname), content=m_txt)
                        if deps:
                            signals["dependency_names"][red_rel] = [redact_spans(d, client_terms) for d in deps]
        if fname in _DOC_NAMES and len(rel.parts) <= 3 and not in_fixture_dir:
            state.doc_count += 1
            cap = 12_000 if fname in _HIGH_SIGNAL_DOCS else 4_000
            if signals is None:
                if fsize > cap:
                    state.truncated_doc_count += 1
            else:
                raw_doc, hit_limit = _read_win(fpath, 131_072)
                if hit_limit:
                    return
                if raw_doc is not None:
                    _record_agent_doc(signals, state, red_rel, raw_doc, cap, client_terms)
        if signals is not None and suffix in _CODE_EXTS and not in_fixture_dir:
            if fsize < 150_000:
                code_txt, hit_limit = _read_win(fpath, 150_000)
                if hit_limit:
                    return
                if code_txt is not None:
                    for lineno, line in enumerate(code_txt.splitlines(), 1):
                        m = _ANN_RE.search(line)
                        if m and len(m.group(2).strip()) >= 5:
                            state.code_annotations_total += 1
                            if len(signals["code_annotations"]) < 50:
                                signals["code_annotations"].append({
                                    "file": red_rel,
                                    "line": lineno,
                                    "tag": m.group(1).upper(),
                                    "text": redact_spans(m.group(2).strip(), client_terms)[:180],
                                })

    for d_name in sorted(child_dir_names):
        if state.traversal_truncated:
            return
        sub = cur_dir / d_name
        try:
            st_sub = os.lstat(sub)
        except OSError:
            state.skipped_count += 1
            continue
        if is_windows_reparse_or_symlink(st_sub) or not stat.S_ISDIR(st_sub.st_mode):
            state.skipped_count += 1
            continue
        _walk_windows(repo_root, rel_dir / d_name, depth + 1, state, signals, client_terms)


def _extract_claude_rules_windows(
    repo_root: Path,
    git_status: str,
    state: _ExtractState,
    signals: dict[str, Any] | None,
    client_terms: list[str] | None,
) -> bool:
    git_inc = False
    tracked_rules: set[str] | None = None
    if signals is not None:
        if git_status == "indeterminate":
            tracked_rules = set()
        elif git_status == "git":
            tracked_rules = set()
            raw_ls, ls_inc = _run_git_bounded_windows(
                ["git", "ls-files", "-z", "--", ".claude/rules"],
                max_bytes=65_536,
                timeout_s=5.0,
                cwd=repo_root,
            )
            if ls_inc:
                git_inc = True
            else:
                tracked_rules = {part.decode("utf-8", errors="surrogateescape") for part in raw_ls.split(b"\x00") if part}

    claude_dir = repo_root / ".claude"
    rules_dir = claude_dir / "rules"
    for p in (claude_dir, rules_dir):
        try:
            st_p = os.lstat(p)
        except OSError:
            return git_inc
        if is_windows_reparse_or_symlink(st_p) or not stat.S_ISDIR(st_p.st_mode):
            return git_inc

    rule_names: list[str] = []
    try:
        with os.scandir(rules_dir) as it:
            for ent in it:
                if not state.charge_walk():
                    break
                rule_names.append(ent.name)
    except OSError:
        state.traversal_truncated = True
        return git_inc

    for rname in sorted(rule_names):
        if signals is None:
            if time.monotonic() > state.deadline:
                state.traversal_truncated = True
                break
        elif not state.check_excerpt_budget():
            break
        if Path(rname).suffix.lower() != ".md":
            continue
        rpath = rules_dir / rname
        if signals is None:
            try:
                st_r = os.lstat(rpath)
            except OSError:
                continue
            if is_windows_reparse_or_symlink(st_r) or not stat.S_ISREG(st_r.st_mode) or st_r.st_nlink != 1:
                continue
            state.doc_count += 1
            if st_r.st_size > 12_000:
                state.truncated_doc_count += 1
            continue
        rel_s = f".claude/rules/{rname}"
        if tracked_rules is not None and rel_s not in tracked_rules:
            continue
        try:
            raw_doc, _ = _read_regular_windows(rpath, 131_072, state.read_budget)
        except OverflowError:
            state.traversal_truncated = True
            break
        except OSError:
            continue
        state.doc_count += 1
        _record_agent_doc(signals, state, redact_spans(rel_s, client_terms), raw_doc, 12_000, client_terms)
    return git_inc


def _extract_signals_windows(
    repo_root: Path,
    bounded_commits: int,
    state: _ExtractState,
    signals: dict[str, Any] | None,
    client_terms: list[str] | None,
) -> bool:
    st_root = os.lstat(repo_root)
    if is_windows_reparse_or_symlink(st_root) or not stat.S_ISDIR(st_root.st_mode):
        raise OSError(f"Repository path must be a real directory (not a symlink or junction): {repo_root}")
    git_collection_incomplete = False
    git_status = "none"
    if signals is not None:
        try:
            os.lstat(repo_root / ".git")
            git_status = "git"
        except FileNotFoundError:
            git_status = "none"
        except OSError:
            git_status = "indeterminate"
            git_collection_incomplete = True

        if git_status == "git":
            raw_git, git_inc = _run_git_bounded_windows(
                ["git", "-c", "core.pager=cat", "log", f"-n{bounded_commits}", "--no-notes", "--no-show-signature", "--pretty=format:%h|%s"],
                max_bytes=131_072,
                timeout_s=10.0,
                cwd=repo_root,
            )
            if raw_git:
                for line in raw_git.decode("utf-8", errors="ignore").splitlines():
                    if "|" in line:
                        sha, subj = line.split("|", 1)
                        if _GIT_GOTCHA_KW_RE.search(subj):
                            signals["git_gotcha_commits"].append({"sha": sha, "subject": redact_spans(subj, client_terms)[:180]})
            if git_inc:
                git_collection_incomplete = True

    _walk_windows(repo_root, Path(), 0, state, signals, client_terms)
    if not state.traversal_truncated and _extract_claude_rules_windows(repo_root, git_status, state, signals, client_terms):
        git_collection_incomplete = True
    return git_collection_incomplete


def extract_signals(
    repo_dir: Path,
    max_commits: int = 60,
    client_terms: list[str] | None = None,
    counts_only: bool = True,
    *,
    include_excerpts: bool | None = None,
) -> dict[str, Any]:
    """Prune ignored/sensitive dirs before descent; zero-read counts-only by default.

    Positional 4th arg remains `counts_only` (default True) for backward safety; pass
    `include_excerpts=True` (keyword) or `counts_only=False` to opt into redacted local excerpts.
    """
    if include_excerpts is not None:
        counts_only = not include_excerpts
    repo_root = repo_dir.resolve()
    bounded_commits = max(1, min(int(max_commits), 200))
    state = _ExtractState(deadline=time.monotonic() + 15.0)
    signals: dict[str, Any] | None = None
    if not counts_only:
        signals = {
            "local_only_warning": _LOCAL_ONLY_WARNING,
            "repo": redact_spans(repo_root.name, client_terms),
            "git_gotcha_commits": [],
            "code_annotations": [],
            "dependency_names": {},
            "agent_docs": {},
            "agent_docs_meta": {},
            "test_files": [],
            "skipped_sensitive_or_ignored_count": 0,
        }
    git_collection_incomplete = False

    if os.name == "nt":
        git_collection_incomplete = _extract_signals_windows(repo_root, bounded_commits, state, signals, client_terms)
    else:
        # Pin ONE root_fd across git log, directory walk, AND git ls-files/.claude/rules
        root_fd = os.open(str(repo_root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            git_status = "none"
            if signals is not None:
                try:
                    os.lstat(".git", dir_fd=root_fd)
                    git_status = "git"
                except FileNotFoundError:
                    git_status = "none"
                except OSError:
                    git_status = "indeterminate"
                    git_collection_incomplete = True

                if git_status == "git" and _collect_git_gotcha_commits(root_fd, bounded_commits, client_terms, signals):
                    git_collection_incomplete = True

            _walk_pinned(Path(), root_fd, 0, state, signals, client_terms)
            if not state.traversal_truncated and _extract_claude_rules(root_fd, git_status, state, signals, client_terms):
                git_collection_incomplete = True
        finally:
            os.close(root_fd)

    if signals is None:
        return {
            "mode": "counts_only",
            "local_only_warning": _LOCAL_ONLY_WARNING,
            "counts": {
                "agent_docs": state.doc_count,
                "truncated_docs": state.truncated_doc_count,
                "dependency_manifests": state.manifest_count,
                "test_files": state.test_files_total,
                "skipped_sensitive_or_ignored_count": state.skipped_count,
                "content_reads_performed": 0,
                "traversal_truncated": state.traversal_truncated,
            },
        }

    signals["skipped_sensitive_or_ignored_count"] = state.skipped_count
    signals["mode"] = "local_excerpts"
    signals["totals"] = {
        "test_files_total": state.test_files_total,
        "test_files_truncated": state.test_files_total > len(signals["test_files"]),
        "code_annotations_total": state.code_annotations_total,
        "code_annotations_truncated": state.code_annotations_total > len(signals["code_annotations"]),
        "traversal_truncated": state.traversal_truncated,
        "git_collection_incomplete": git_collection_incomplete,
    }
    return signals
