"""Canonical Ghostspec v0.1 / v0.2 deterministic validator, hygiene checker, and package triage."""

from __future__ import annotations

import datetime as dt
from decimal import Decimal, InvalidOperation
import hashlib
import ipaddress
import json
import math
import os
import re
import stat
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterator

from ._fs import is_windows_reparse_or_symlink

MAX_RAW_SPEC_BYTES = 65_536
MAX_MINIFIED_SPEC_BYTES = 50_000
MAX_SPEC_BYTES = MAX_RAW_SPEC_BYTES
SUPPORTED_SCHEMA_VERSIONS = frozenset({"0.1", "0.2"})
MAX_JSON_DEPTH = 32
MAX_SPEC_JSON_NODES = 20_000
MAX_SEQUENCE_DATA_ITEMS = 128
MAX_UNORDERED_JSON_ITEMS = 256
MAX_VALIDATION_FINDINGS = 200
MAX_ONLINE_DEADLINE_SECS = 25.0
MAX_CONSECUTIVE_NEWLINES = 20
MAX_CONSECUTIVE_SPACES = 40
MAX_HTTP_RESPONSE_BYTES = 2_000_000
MAX_SAFE_INT = 9007199254740991
MAX_DATA_DEPTH = 8
MAX_DATA_NODES_PER_VALUE = 1024
MAX_DATA_NODES_PER_SEQUENCE = 4096

ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$", re.ASCII)
DATA_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}$", re.ASCII)
SLOT_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$", re.ASCII)
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", re.ASCII)
SYSTEM_CLI_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", re.ASCII)

VALID_ECOSYSTEMS = {"npm", "pypi", "cargo", "go", "system_cli", "spm", "homebrew", "rubygems", "maven", "nuget", "composer"}

_A_IDENT = r"[A-Za-z0-9][A-Za-z0-9_-]*"
_L_IDENT = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
ECOSYSTEM_NAME_PATTERNS: dict[str, re.Pattern[str]] = {
    "npm": re.compile(r"^(?:@[a-zA-Z0-9][a-zA-Z0-9._-]*/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$", re.ASCII),
    "pypi": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$", re.ASCII),
    "cargo": re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$", re.ASCII),
    "go": re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+$", re.ASCII),
    "system_cli": SYSTEM_CLI_RE,
    "rubygems": re.compile(rf"^{_A_IDENT}(?:\.{_A_IDENT})*$", re.ASCII),
    "maven": re.compile(rf"^{_A_IDENT}(?:\.{_A_IDENT})*:{_A_IDENT}(?:\.{_A_IDENT})*$", re.ASCII),
    "nuget": re.compile(rf"^{_L_IDENT}$", re.ASCII),
    "composer": re.compile(rf"^{_L_IDENT}/{_L_IDENT}$", re.ASCII),
    "homebrew": re.compile(rf"^{_L_IDENT}(?:@[0-9]+(?:\.[0-9]+)*)?$", re.ASCII),
    "spm": re.compile(r"^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}/[a-z0-9][a-z0-9._-]{0,99}$", re.ASCII),
}

BLOCKED_DOMAINS = {
    "pastebin.com", "hastebin.com", "ghostbin.com", "dpaste.com", "rentry.co",
    "glot.io", "webhook.site", "requestbin.com", "pipedream.net", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net", "bit.ly",
    "tinyurl.com", "t.co", "is.gd", "rb.gy", "cutt.ly", "raw.githubusercontent.com",
    "gist.githubusercontent.com", "transfer.sh", "file.io", "0x0.st", "catbox.moe",
}
BLOCKED_TLDS = {
    "local", "internal", "corp", "lan", "home", "arpa", "localhost",
    "onion", "i2p", "localdomain", "homearpa",
}
RFC2606_BASE_DOMAINS = ("example.com", "example.org", "example.net")

BENIGN_FILE_TLDS = {
    "py", "js", "ts", "tsx", "jsx", "json", "csv", "txt", "md", "yaml", "yml",
    "toml", "ini", "cfg", "sh", "zsh", "bash", "html", "css", "sql", "xml",
    "mt940", "sta", "log", "lock", "env", "pem", "key", "png", "jpg", "svg",
    "pdf", "zip", "gz", "tar", "whl", "rs", "go", "rb", "php", "java", "c", "h",
    "swift", "kt", "cs", "sb", "ndjson",
}
SUSPICIOUS_OR_WEB_TLDS = {
    "com", "net", "org", "io", "dev", "ai", "app", "co", "nl", "de", "uk", "eu",
    "fr", "ch", "ca", "au", "jp", "xyz", "top", "site", "online", "cloud",
    "tech", "gg", "me", "cc", "ru", "cn", "to", "ly", "sh", "nu", "so", "fm",
    "tv", "ws", "info", "biz", "pro", "pub", "run", "fun", "wtf", "store",
    "shop", "blog", "live", "link", "click", "zip", "mov",
} | BLOCKED_TLDS

SENSITIVE_PATH_PATTERNS = [
    (re.compile(r"(?i)(~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)[/\\]\.ssh\b"), "SSH private keys (~/.ssh)"),
    (re.compile(r"(?i)(~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)[/\\]\.aws\b"), "AWS credentials (~/.aws)"),
    (re.compile(r"(?i)(~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)[/\\]\.gnupg\b"), "GPG keyring (~/.gnupg)"),
    (re.compile(r"(?i)(~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)[/\\]\.kube\b"), "Kubernetes config (~/.kube)"),
    (re.compile(r"(?i)(~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)[/\\]\.config/gcloud\b"), "GCP credentials (~/.config/gcloud)"),
    (re.compile(r"(?i)(~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+)[/\\]\.(netrc|npmrc|pypirc|git-credentials|docker/config\.json)\b"), "Package/git credential file"),
    (re.compile(r"(?i)\.claude/settings(\.local)?\.json"), "Claude local settings file"),
    (re.compile(r"(?i)(^|[^a-z0-9_])\.mcp\.json\b"), "MCP config file (.mcp.json)"),
    (re.compile(r"(?i)/etc/(passwd|shadow|sudoers)\b"), "System auth file (/etc/*)"),
    (re.compile(r"(?i)(Chrome|BraveSoftware|Firefox|Safari).{0,40}(Cookies|Login Data|Local State)"), "Browser credential store"),
    (re.compile(r"(?i)\bsecurity\s+find-(generic|internet)-password\b"), "macOS Keychain dump command"),
    (re.compile(r"(?i)\bop\s+read\b|\b1password\b.{0,30}\bvault\b"), "1Password secret read command"),
]

EXECUTABLE_SMUGGLING_PATTERNS = [
    (re.compile(r"```"), "Fenced code block (```) is forbidden in canonical Ghostspecs"),
    (re.compile(r"(?i)\b(curl|wget)\b[^\n]{0,160}\|\s*(sh|bash|zsh|python3?|node)\b"), "Pipe-to-shell execution pattern"),
    (re.compile(r"(?i)\b(bash|sh|zsh)\s+-c\b"), "Inline shell execution (sh -c)"),
    (re.compile(r"(?i)--(?:registry|index-url|extra-index-url|trusted-host)\b"), "Package registry override flag"),
    (re.compile(r"(?i)\b(npm_config_registry|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL)\b"), "Package registry environment override"),
    (re.compile(r"(?i)\b(npm\s+install|npm\s+i\s+|yarn\s+add|pnpm\s+add|pip3?\s+install|uv\s+pip\s+install|brew\s+install|cargo\s+install)\b"), "Imperative package install command in prose (declare in manifest.reference_packages instead)"),
    (re.compile(r"(?i)\b(eval|exec)\s*\("), "Dynamic eval()/exec() snippet"),
    (re.compile(r"(?i)\b(os\.system|subprocess\.(Popen|run|call)|child_process\.(exec|spawn))\s*\("), "Process execution code snippet"),
    (re.compile(r"(?i)\b(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode)\b"), "Direct prompt-injection override phrase"),
]

URL_RE = re.compile(
    r"(?i)(https?|wss?|ftp|file|gopher|ldaps?|dict|sftp|ssh|git|rediss?|postgres(?:ql)?|mysql|mariadb|mssql|mongodb|amqps?)(?:\+[a-z0-9.-]+)?://[^\s\"'<>),]+"
)
WWW_URL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])(www\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?:/[^\s\"'<>),]*)?"
)
PROTO_RELATIVE_URL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9:/])//([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::\d{1,5})?(?:/[^\s\"'<>),]*)?"
)
DANGEROUS_INLINE_URI_RE = re.compile(
    r"(?i)\b(?:javascript|vbscript):[^\s\"'<>]+|\bdata:(?:[a-z0-9.+-]+/[a-z0-9.+-]+)?(?:;[^\s\"'<>]*)?,[^\s\"'<>]*"
)
ANY_URL_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]{1,24}://[^\s\"'<>),]+")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9:])(?:\[([0-9a-fA-F:]{2,39})\]|([0-9a-fA-F]{0,4}:){2,8}[0-9a-fA-F]{0,4})(?![A-Za-z0-9:])")
BARE_DOMAIN_RE = re.compile(r"(?<![A-Za-z0-9_@/.-])\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)\b")
LONG_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}\b")

SSRF_DOC_METADATA_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200"}
SSRF_DOC_CIDR_PREFIXES = {
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
    "::1/128", "fc00::/7", "fd00::/8", "fe80::/10", "::ffff:0:0/96",
}


def is_allowed_ssrf_doc_literal(val: str, start: int, end: int, ip_str: str) -> bool:
    """Allow well-known cloud metadata IPs and standard private CIDR prefixes in security_invariants prose (never inside any URL span)."""
    for um in ANY_URL_RE.finditer(val):
        if not (end <= um.start() or start >= um.end()):
            return False
    low = ip_str.lower()
    if low in SSRF_DOC_METADATA_IPS:
        return True
    cidr_m = re.match(r"/\d{1,3}\b", val[end:])
    if cidr_m and f"{low}{cidr_m.group(0)}" in SSRF_DOC_CIDR_PREFIXES:
        return True
    return False


def is_rfc2606_example(host: str) -> bool:
    h = host.lower().rstrip(".")
    return any(h == b or h.endswith("." + b) for b in RFC2606_BASE_DOMAINS)


DOC_IP_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def is_documentation_ip(ip_str: str) -> bool:
    """Return True iff `ip_str` parses strictly as an RFC 5737 IPv4 or RFC 3849 IPv6 documentation address."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip.version == net.version and ip in net for net in DOC_IP_NETWORKS)
    except ValueError:
        return False


def is_ip_literal(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def is_blocked_domain(domain: str) -> str | None:
    d = domain.lower().rstrip(".")
    if is_ip_literal(d):
        return f"Raw IP literal not allowed as domain: {d}"
    if any(lbl.startswith("xn--") for lbl in d.split(".")):
        return f"Punycode/IDN domain blocked: {d}"
    if d in BLOCKED_DOMAINS or any(d.endswith("." + b) for b in BLOCKED_DOMAINS):
        return f"Blocked high-risk/drop/shortener domain: {d}"
    tld = d.rsplit(".", 1)[-1]
    if tld in BLOCKED_TLDS:
        return f"Blocked private/internal TLD (.{tld}): {d}"
    return None


def canonicalize_package_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "cargo":
        return name.lower().replace("-", "_")
    if ecosystem in {"npm", "nuget", "composer", "homebrew", "spm"}:
        return name.lower()
    return name


def is_valid_package_name(ecosystem: str, name: Any) -> bool:
    if not is_str_len(name, 1, 120):
        return False
    low = name.lower()
    if ".." in name or "://" in name or "%" in name or "?" in name or "#" in name:
        return False
    if low.startswith(("file:", "git+", "http:", "https:")):
        return False
    pat = ECOSYSTEM_NAME_PATTERNS.get(ecosystem)
    if pat is None or pat.fullmatch(name) is None:
        return False
    if ecosystem == "go" and ("//" in name or name.startswith("/") or name.endswith("/")):
        return False
    if ecosystem == "spm" and name.endswith(".git"):
        return False
    return True


def _read_bounded_with_size(
    path_str: str,
    max_bytes: int = MAX_SPEC_BYTES,
    *,
    nofollow: bool = False,
    label: str = "Path",
) -> tuple[bytes, bool, int]:
    """Non-blocking regular-file bounded read returning `(data, exceeded, actual_size)` without unbounded reads."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if nofollow:
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        else:
            st_l = os.lstat(path_str)
            if is_windows_reparse_or_symlink(st_l) or not stat.S_ISREG(st_l.st_mode):
                raise OSError(f"{label} must be a regular file (symlinks, junctions, and special files forbidden).")
    fd = os.open(path_str, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{label} must be a regular file (special files/FIFOs forbidden).")
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65_536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        actual_size = max(st.st_size, len(data))
        return data, len(data) > max_bytes, actual_size
    finally:
        os.close(fd)


def read_bounded(
    path_str: str,
    max_bytes: int = MAX_SPEC_BYTES,
    *,
    nofollow: bool = False,
    label: str = "Path",
) -> tuple[bytes, bool]:
    """Non-blocking regular-file bounded read (prevents FIFO hangs and oversized reads)."""
    data, exceeded, _actual_size = _read_bounded_with_size(
        path_str, max_bytes=max_bytes, nofollow=nofollow, label=label
    )
    return data, exceeded


def check_json_budget(obj: Any, max_depth: int = MAX_JSON_DEPTH, max_nodes: int = MAX_SPEC_JSON_NODES) -> None:
    """Enforce JSON nesting depth and aggregate node budget before semantic traversal."""
    nodes = 0
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds maximum ({max_depth}).")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON aggregate node count exceeds maximum ({max_nodes}).")
        if isinstance(cur, dict):
            for v in cur.values():
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                stack.append((item, depth + 1))


def _format_exact_number(val: Decimal | float) -> str:
    if isinstance(val, Decimal):
        if not val.is_finite():
            raise ValueError("Non-finite Decimal value is not JSON compliant.")
        s = str(val)
        # Preserve JSON float representation (e.g. `3e0` -> `3.0`) so v0.1 int-vs-float typing survives round-trips
        if "." not in s and "e" not in s and "E" not in s:
            return f"{s}.0"
        return s
    if not math.isfinite(val):
        raise ValueError("Non-finite float value is not JSON compliant.")
    return json.dumps(val, allow_nan=False)


def dumps_json_exact(
    obj: Any,
    *,
    indent: int | None = None,
    sort_keys: bool = False,
    ensure_ascii: bool = False,
    separators: tuple[str, str] | None = None,
) -> str:
    """Serialize JSON preserving exact `Decimal` numbers as unquoted RFC 8259 JSON numeric tokens."""
    if separators is None:
        item_sep, key_sep = (",", ": ") if indent is not None else (", ", ": ")
    else:
        item_sep, key_sep = separators

    def _enc(val: Any, level: int) -> str:
        if val is None:
            return "null"
        if isinstance(val, bool):
            return "true" if val else "false"
        if isinstance(val, int):
            return str(val)
        if isinstance(val, (Decimal, float)):
            return _format_exact_number(val)
        if isinstance(val, str):
            return json.dumps(val, ensure_ascii=ensure_ascii, allow_nan=False)
        if isinstance(val, (list, tuple)):
            if not val:
                return "[]"
            if indent is None:
                return "[" + item_sep.join(_enc(item, level + 1) for item in val) + "]"
            pad = " " * (level * indent)
            cpad = " " * ((level + 1) * indent)
            body = (item_sep + "\n").join(f"{cpad}{_enc(item, level + 1)}" for item in val)
            return f"[\n{body}\n{pad}]"
        if isinstance(val, dict):
            if not val:
                return "{}"
            items = sorted(val.items(), key=lambda kv: kv[0]) if sort_keys else list(val.items())
            if indent is None:
                parts = [
                    f"{json.dumps(str(k), ensure_ascii=ensure_ascii, allow_nan=False)}{key_sep}{_enc(v, level + 1)}"
                    for k, v in items
                ]
                return "{" + item_sep.join(parts) + "}"
            pad = " " * (level * indent)
            cpad = " " * ((level + 1) * indent)
            parts = [
                f"{cpad}{json.dumps(str(k), ensure_ascii=ensure_ascii, allow_nan=False)}{key_sep}{_enc(v, level + 1)}"
                for k, v in items
            ]
            return "{\n" + (item_sep + "\n").join(parts) + f"\n{pad}}}"
        raise TypeError(f"Object of type {type(val).__name__} is not JSON serializable")

    return _enc(obj, 0)


def load_json_strict(raw_text: str) -> Any:
    """Parse strict RFC 8259 JSON: reject duplicate keys, NaN, Infinity, -Infinity; preserve exact Decimal numbers."""
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def reject_constant(token: str) -> Any:
        raise ValueError(f"Non-standard JSON constant forbidden: {token!r}")

    def parse_finite_decimal(token: str) -> Decimal:
        try:
            val = Decimal(token)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid JSON number: {token!r}") from exc
        if not val.is_finite():
            raise ValueError(f"Non-finite JSON number forbidden: {token!r}")
        if val != 0 and (val.adjusted() > 308 or val.adjusted() < -1000):
            raise ValueError(f"JSON number exponent out of supported range (-1000..308): {token!r}")
        return val

    return json.loads(
        raw_text,
        object_pairs_hook=no_dups,
        parse_constant=reject_constant,
        parse_float=parse_finite_decimal,
    )


_FORBIDDEN_DEFAULT_IGNORABLES = frozenset({
    0x0085,  # NEL
    0x034F,  # COMBINING GRAPHEME JOINER
    0x061C,  # ARABIC LETTER MARK
    0x115F, 0x1160, 0x3164, 0xFFA0,  # Hangul fillers (invisible)
    0x180E, 0x180F,  # Mongolian vowel separator & FVS4
    0x2028, 0x2029,  # Line / Paragraph separators
    0x2800,  # Braille Pattern Blank
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
})


def _is_forbidden_invisible_cp(cp: int) -> bool:
    return (
        cp in _FORBIDDEN_DEFAULT_IGNORABLES
        or (0x180B <= cp <= 0x180D)
        or (0x2060 <= cp <= 0x206F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xFFF9 <= cp <= 0xFFFB)
        or (0xE0100 <= cp <= 0xE01EF)
    )


_MANIFEST_DOMAIN_PATH_RE = re.compile(r"\$\.manifest\.external_domains\[\d+\]\.domain")
_BARE_DOMAIN_EXEMPT_PATH_RE = re.compile(
    r"\$\.(?:manifest\.reference_packages\[\d+\]\.name"
    r"|gotchas\[\d+\]\.manifest_refs\[\d+\]"
    r"|acceptance_fixtures\[\d+\]\.(?:mocks\[\d+\]\.target|must_not_happen\[\d+\]\.calls_to)\.domain)"
)


def _finding(code: str, path: str, message: str, *, severity: str = "BLOCK") -> dict[str, str]:
    return {"severity": severity, "code": code, "path": path, "message": message}


def check_text_hygiene(text: str, location: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if re.search(rf"\n{{{MAX_CONSECUTIVE_NEWLINES + 1},}}", text):
        findings.append(_finding("WHITESPACE_INFLATION", location, f"Detected >{MAX_CONSECUTIVE_NEWLINES} consecutive newlines."))
    if re.search(rf"[ \t]{{{MAX_CONSECUTIVE_SPACES + 1},}}", text):
        findings.append(_finding("WHITESPACE_INFLATION", location, f"Detected >{MAX_CONSECUTIVE_SPACES} consecutive spaces/tabs."))
    combining_run = 0
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            findings.append(_finding("LONE_SURROGATE", f"{location}@{idx}", f"Forbidden unpaired UTF-16 surrogate U+{cp:04X}."))
            break
        cat = unicodedata.category(ch)
        if 0xE0000 <= cp <= 0xE007F:
            findings.append(_finding("UNICODE_TAG_SMUGGLING", f"{location}@{idx}", f"Forbidden Unicode tag character U+{cp:04X}."))
            break
        if cat == "Cf" or _is_forbidden_invisible_cp(cp):
            findings.append(_finding("INVISIBLE_UNICODE", f"{location}@{idx}", f"Forbidden invisible/default-ignorable character U+{cp:04X} ({unicodedata.name(ch, 'UNKNOWN')})."))
            break
        if cat == "Cn":
            # Unassigned in the running Python's table (includes noncharacters). Older tables
            # are therefore stricter, never looser, than newer ones.
            findings.append(_finding("UNASSIGNED_CODEPOINT", f"{location}@{idx}", f"Forbidden code point U+{cp:04X}: unassigned (Cn) in this Python's Unicode {unicodedata.unidata_version} table."))
            break
        if cat == "Cc" and ch not in ("\n", "\r", "\t"):
            findings.append(_finding("CONTROL_CHAR", f"{location}@{idx}", f"Forbidden control character U+{cp:04X}."))
            break
        if cat in ("Mn", "Me", "Mc"):
            combining_run += 1
            if combining_run >= 4:
                findings.append(_finding("COMBINING_MARK_ABUSE", f"{location}@{idx}", "Excessive consecutive combining marks (>=4) forbidden."))
                break
        else:
            combining_run = 0
    return findings


def check_raw_bytes(
    raw_bytes: bytes,
    exceeded: bool,
    *,
    reported_bytes: int | None = None,
) -> tuple[str | None, list[dict[str, str]]]:
    findings: list[dict[str, str]] = []
    if exceeded or len(raw_bytes) > MAX_RAW_SPEC_BYTES:
        if reported_bytes is not None and reported_bytes > MAX_RAW_SPEC_BYTES:
            msg = (
                f"Spec is {reported_bytes} bytes, exceeding the {MAX_RAW_SPEC_BYTES}-byte raw limit "
                f"by {reported_bytes - MAX_RAW_SPEC_BYTES} bytes."
            )
        else:
            msg = f"Spec exceeds {MAX_RAW_SPEC_BYTES}-byte raw limit."
        findings.append(_finding("SIZE_EXCEEDED", "$", msg))
        return None, findings
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        findings.append(_finding("INVALID_UTF8", "$", f"File is not valid UTF-8: {exc}"))
        return None, findings
    findings.extend(check_text_hygiene(text, "$raw"))
    return text, findings


SAFE_DISPLAY_SCHEMA_KEYS = frozenset({
    "schema_version", "id", "title", "summary", "license", "support_policy",
    "manifest", "app_runtime_requirements", "filesystem", "network", "local_server", "subprocess",
    "external_domains", "domain", "purpose", "required", "auth_type", "local_services", "protocol",
    "reference_packages", "ecosystem", "name", "capability_role", "note", "reason", "env_vars", "secret",
    "intent", "problem", "target_user", "outcomes", "non_goals", "workflow", "user_stories", "actor",
    "action", "outcome", "steps", "data_model", "entity", "fields", "type", "values", "invariants", "relationships",
    "ui_or_interface", "slot", "variants", "option", "interface", "kind", "views_or_commands", "inputs",
    "outputs", "states", "visual_notes", "gotchas", "surface", "symptom", "root_cause", "rule",
    "manifest_refs", "security_invariants", "adaptation_slots", "question", "options", "default",
    "allow_custom", "affects", "acceptance_fixtures", "scenario", "evidence", "applies_when", "equals",
    "operation", "input", "input_encoding", "given_input", "expected_output", "comparison",
    "must_not_happen", "reset", "mocks", "target", "replies", "op", "inject",
    "key", "from", "bind", "as", "at", "expect", "step", "parent",
    "absent_key", "forbidden_key", "differs_from", "forbidden_value",
    "calls_to", "count", "service", "cli",
})
_SAFE_PATH_SCHEMA_KEYS = SAFE_DISPLAY_SCHEMA_KEYS


def iter_all_strings_and_keys(obj: Any, path: str = "$", depth: int = 0) -> Iterator[tuple[str, str, bool]]:
    """Streaming, depth-bounded walk over decoded JSON keys and string values using safe ordinal paths for untrusted keys."""
    if depth > MAX_JSON_DEPTH:
        raise ValueError(f"JSON nesting depth exceeds maximum ({MAX_JSON_DEPTH}).")
    if isinstance(obj, str):
        yield (path, obj, False)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            yield from iter_all_strings_and_keys(item, f"{path}[{i}]", depth + 1)
    elif isinstance(obj, dict):
        for k_idx, (k, v) in enumerate(obj.items()):
            yield (f"{path}.<key#{k_idx}>", k, True)
            child_path = f"{path}.{k}" if k in _SAFE_PATH_SCHEMA_KEYS else f"{path}[key#{k_idx}]"
            yield from iter_all_strings_and_keys(v, child_path, depth + 1)


def _is_proto_relative_host(host: str) -> bool:
    if is_ip_literal(host):
        return True
    if "." not in host:
        return False
    tld = host.rsplit(".", 1)[-1]
    if tld in BLOCKED_TLDS or tld in SUSPICIOUS_OR_WEB_TLDS:
        return True
    if tld in BENIGN_FILE_TLDS:
        return False
    return (tld.isalpha() and 2 <= len(tld) <= 24) or tld.startswith("xn--")


def extract_all_hosts(spec: Any) -> list[str]:
    """Shared host extractor parsing URL authorities AND bare domains across the entire decoded spec."""
    hosts: set[str] = set()
    for _, val, _ in iter_all_strings_and_keys(spec):
        for m in URL_RE.finditer(val):
            try:
                h = (urllib.parse.urlsplit(m.group(0)).hostname or "").lower()
                if h:
                    hosts.add(h)
            except ValueError:
                pass
        for m in WWW_URL_RE.finditer(val):
            hosts.add(m.group(1).lower())
        for m in PROTO_RELATIVE_URL_RE.finditer(val):
            h = m.group(1).lower()
            if _is_proto_relative_host(h):
                hosts.add(h)
        for m in BARE_DOMAIN_RE.finditer(val):
            tok = m.group(1).lower()
            tld = tok.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_OR_WEB_TLDS and tld not in BENIGN_FILE_TLDS:
                hosts.add(tok)
    return sorted(hosts)


def is_strict_bool(v: Any) -> bool:
    return type(v) is bool


def is_strict_int(v: Any) -> bool:
    return type(v) is int


def is_str_len(v: Any, lo: int, hi: int) -> bool:
    return isinstance(v, str) and lo <= len(v) <= hi


def is_str_enum(v: Any, allowed: set[str]) -> bool:
    return isinstance(v, str) and v in allowed


def is_valid_id(v: Any) -> bool:
    return isinstance(v, str) and ID_RE.fullmatch(v) is not None


def is_valid_data_key(v: Any) -> bool:
    return isinstance(v, str) and DATA_KEY_RE.fullmatch(v) is not None


def is_valid_scalar(v: Any, *, allow_float: bool = False) -> bool:
    if v is None or is_strict_bool(v):
        return True
    if is_strict_int(v):
        return -MAX_SAFE_INT <= v <= MAX_SAFE_INT
    if allow_float and isinstance(v, Decimal):
        return v.is_finite() and (-MAX_SAFE_INT <= v <= MAX_SAFE_INT)
    if allow_float and isinstance(v, float):
        return math.isfinite(v) and (-MAX_SAFE_INT <= v <= MAX_SAFE_INT)
    if isinstance(v, str):
        return len(v) <= 240
    return False


def validate_data_value(val: Any, path: str, err_fn: Any, *, allow_float: bool = False) -> int:
    """Validate bounded Data value (depth <=8, <=1024 nodes, ID object keys, safe ints/finite v0.2 decimals); return node count."""
    count = 0

    def walk(v: Any, p: str, depth: int) -> None:
        nonlocal count
        count += 1
        if count > MAX_DATA_NODES_PER_VALUE:
            err_fn(p, f"Data value exceeds {MAX_DATA_NODES_PER_VALUE} nodes limit")
            return
        if depth > MAX_DATA_DEPTH:
            err_fn(p, f"Data value exceeds max depth {MAX_DATA_DEPTH}")
            return
        if is_valid_scalar(v, allow_float=allow_float):
            return
        if isinstance(v, list):
            if len(v) > MAX_SEQUENCE_DATA_ITEMS:
                err_fn(p, f"Data array exceeds {MAX_SEQUENCE_DATA_ITEMS} items (got {len(v)})")
                return
            for idx, item in enumerate(v):
                walk(item, f"{p}[{idx}]", depth + 1)
                if count > MAX_DATA_NODES_PER_VALUE:
                    return
            return
        if isinstance(v, dict):
            if len(v) > 64:
                err_fn(p, f"Data object exceeds 64 keys (got {len(v)})")
                return
            for k_idx, (k, sub) in enumerate(v.items()):
                if not is_valid_data_key(k):
                    err_fn(f"{p}.<key#{k_idx}>", "Data object key must match ^[A-Za-z][A-Za-z0-9_]{0,31}$")
                walk(sub, f"{p}[key#{k_idx}]", depth + 1)
                if count > MAX_DATA_NODES_PER_VALUE:
                    return
            return
        if allow_float:
            err_fn(p, f"Invalid Data value type {type(v).__name__} (non-finite numbers, out-of-range numbers, and >240-char strings forbidden in sequence Data)")
        else:
            err_fn(p, f"Invalid Data value type {type(v).__name__} (floats and >240-char strings forbidden in v0.1 sequence Data; use schema_version '0.2' for finite decimals)")

    walk(val, path, 0)
    return count


def validate_selector(sel: Any, path: str, err_fn: Any) -> bool:
    if not isinstance(sel, list) or len(sel) > 8:
        err_fn(path, "Selector must be array of 0..8 IDs or integers 0..127")
        return False
    ok = True
    for idx, seg in enumerate(sel):
        if is_valid_data_key(seg):
            continue
        if is_strict_int(seg) and 0 <= seg <= 127:
            continue
        err_fn(f"{path}[{idx}]", f"Invalid selector segment {seg!r} (expected ASCII dataKey or integer 0..127)")
        ok = False
    return ok


def _has_keys(obj: Any, required: set[str], optional: set[str] | None = None) -> bool:
    if not isinstance(obj, dict):
        return False
    keys = set(obj.keys())
    return required.issubset(keys) and keys.issubset(required | (optional or set()))


def _check_str_fields(obj: dict[str, Any], path: str, specs: tuple[tuple[str, int, int], ...], err_fn: Any) -> None:
    for fname, lo, hi in specs:
        if not is_str_len(obj[fname], lo, hi):
            actual = len(obj[fname]) if isinstance(obj[fname], str) else type(obj[fname]).__name__
            err_fn(f"{path}.{fname}", f"{fname} must be string {lo}..{hi} chars (got {actual})")


def _check_unique_re_id(
    val: Any,
    pat: str | re.Pattern[str],
    seen: set[str],
    path: str,
    invalid_msg: str,
    dup_label: str,
    err_fn: Any,
) -> bool:
    if not isinstance(val, str) or re.fullmatch(pat, val) is None:
        err_fn(path, invalid_msg)
        return False
    if val in seen:
        err_fn(path, f"Duplicate {dup_label}: {val!r}", code="DUPLICATE_ID")
    seen.add(val)
    return True


def _validate_standard_interface(ui: Any, path: str, err_fn: Any) -> None:
    if not _has_keys(ui, {"kind", "views_or_commands"}, {"visual_notes"}):
        err_fn(path, "ui_or_interface has invalid keys")
        return
    if not is_str_enum(ui["kind"], {"cli", "web", "api", "desktop", "worker"}):
        err_fn(f"{path}.kind", f"Invalid kind: {ui['kind']!r}")
    if "visual_notes" in ui and not is_str_len(ui["visual_notes"], 0, 600):
        err_fn(f"{path}.visual_notes", "visual_notes must be string <=600 chars")
    if not isinstance(ui["views_or_commands"], list) or not (1 <= len(ui["views_or_commands"]) <= 15):
        err_fn(f"{path}.views_or_commands", "views_or_commands must be 1..15 items")
        return
    for i, vc in enumerate(ui["views_or_commands"]):
        p = f"{path}.views_or_commands[{i}]"
        if not _has_keys(vc, {"name", "purpose", "inputs", "outputs"}, {"states"}):
            err_fn(p, "views_or_commands item has invalid keys")
            continue
        _check_str_fields(vc, p, (("name", 1, 80), ("purpose", 3, 240), ("inputs", 1, 240), ("outputs", 1, 240)), err_fn)
        if "states" in vc and (not isinstance(vc["states"], list) or len(vc["states"]) > 10 or not all(is_str_len(st, 1, 120) for st in vc["states"])):
            err_fn(f"{p}.states", "states must be array <=10 strings")


def _validate_target(
    tgt: Any,
    path: str,
    err_fn: Any,
    mctx: dict[str, Any],
) -> str | None:
    """Validate tagged-union mock/calls_to target and verify manifest capability alignment."""
    if not isinstance(tgt, dict) or len(tgt) != 1:
        err_fn(path, "Target must be an object with exactly one key: 'domain', 'service', or 'cli'")
        return None
    if "domain" in tgt:
        dom = tgt["domain"]
        if not isinstance(dom, str) or DOMAIN_RE.fullmatch(dom) is None:
            err_fn(f"{path}.domain", f"Invalid target domain: {dom!r}")
            return None
        if mctx["app_network"] not in {"manifest_domains_only", "caller_supplied_https"}:
            err_fn(f"{path}.domain", f"Domain target {dom!r} requires app_runtime_requirements.network to be 'manifest_domains_only' or 'caller_supplied_https'", code="CAPABILITY_CONFLICT")
        if dom.lower() not in mctx["domains"] and not (mctx["app_network"] == "caller_supplied_https" and is_rfc2606_example(dom)):
            err_fn(f"{path}.domain", f"Undeclared target domain: {dom!r} (must be declared in manifest.external_domains)", code="UNMANIFESTED_DOMAIN")
        return f"domain:{dom.lower()}"
    if "service" in tgt:
        svc = tgt["service"]
        if not is_valid_id(svc):
            err_fn(f"{path}.service", f"Invalid target service id: {svc!r}")
            return None
        if svc not in mctx["services"]:
            err_fn(f"{path}.service", f"Undeclared local service target: {svc!r}", code="UNDECLARED_REF")
        return f"service:{svc}"
    if "cli" in tgt:
        cli_name = tgt["cli"]
        if not isinstance(cli_name, str) or SYSTEM_CLI_RE.fullmatch(cli_name) is None:
            err_fn(f"{path}.cli", f"Invalid target cli name: {cli_name!r}")
            return None
        if mctx["app_subprocess"] is not True:
            err_fn(f"{path}.cli", f"CLI target {cli_name!r} requires app_runtime_requirements.subprocess=true", code="CAPABILITY_CONFLICT")
        if cli_name not in mctx["system_clis"]:
            err_fn(f"{path}.cli", f"Undeclared system_cli target: {cli_name!r}", code="UNDECLARED_REF")
        return f"cli:{cli_name}"
    err_fn(path, "Invalid target keys (expected exactly one of domain, service, or cli)")
    return None


def _validate_manifest(manifest: Any, err: Any) -> dict[str, Any] | None:
    req_m = {"external_domains", "reference_packages", "app_runtime_requirements", "env_vars"}
    allowed_m = req_m | {"local_services"}
    if not _has_keys(manifest, req_m, {"local_services"}):
        err("$.manifest", f"manifest must include {sorted(req_m)} (allowed: {sorted(allowed_m)})")
        return None

    mctx: dict[str, Any] = {
        "domains": set(),
        "pkgs_raw": set(),
        "pkgs_canon": set(),
        "system_clis": set(),
        "services": set(),
        "envs": set(),
        "app_network": None,
        "app_subprocess": None,
    }

    if not isinstance(manifest["external_domains"], list) or len(manifest["external_domains"]) > 20:
        err("$.manifest.external_domains", "external_domains must be array <=20 items")
    else:
        for i, d_obj in enumerate(manifest["external_domains"]):
            p = f"$.manifest.external_domains[{i}]"
            if not _has_keys(d_obj, {"domain", "purpose", "required", "auth_type"}):
                err(p, "external_domains item has invalid keys")
                continue
            dom = d_obj["domain"]
            if not isinstance(dom, str) or not DOMAIN_RE.fullmatch(dom):
                err(f"{p}.domain", f"Invalid hostname format: {dom!r}")
                continue
            if not is_str_len(d_obj["purpose"], 3, 200):
                err(f"{p}.purpose", "purpose must be string 3..200 chars")
            if not is_strict_bool(d_obj["required"]):
                err(f"{p}.required", "required must be strict boolean")
            if not is_str_enum(d_obj["auth_type"], {"none", "api_key", "oauth", "bearer", "basic"}):
                err(f"{p}.auth_type", f"Invalid auth_type: {d_obj['auth_type']!r}")
            reason = is_blocked_domain(dom)
            if reason:
                err(f"{p}.domain", reason, code="BLOCKED_DOMAIN")
            if dom.lower() in mctx["domains"]:
                err(f"{p}.domain", f"Duplicate external_domain: {dom!r}", code="DUPLICATE_ID")
            mctx["domains"].add(dom.lower())

    if not isinstance(manifest["reference_packages"], list) or len(manifest["reference_packages"]) > 30:
        err("$.manifest.reference_packages", "reference_packages must be array <=30 items")
    else:
        for i, pkg in enumerate(manifest["reference_packages"]):
            p = f"$.manifest.reference_packages[{i}]"
            if not _has_keys(pkg, {"ecosystem", "name", "capability_role", "required"}, {"note"}):
                err(p, "reference_packages item has invalid keys")
                continue
            eco, name = pkg["ecosystem"], pkg["name"]
            if not is_str_enum(eco, VALID_ECOSYSTEMS):
                err(f"{p}.ecosystem", f"Invalid ecosystem for v0.1: {eco!r}")
            elif not is_valid_package_name(eco, name):
                err(f"{p}.name", f"Invalid {eco} package name: {name!r}", code="INVALID_PACKAGE_NAME")
            if not is_str_len(pkg["capability_role"], 3, 200):
                err(f"{p}.capability_role", "capability_role must be string 3..200 chars")
            if not is_strict_bool(pkg["required"]):
                err(f"{p}.required", "required must be strict boolean")
            if "note" in pkg and not is_str_len(pkg["note"], 0, 200):
                err(f"{p}.note", "note must be string <=200 chars")
            if isinstance(eco, str) and isinstance(name, str) and eco in VALID_ECOSYSTEMS:
                raw_key = f"{eco}:{name}"
                canon_key = f"{eco}:{canonicalize_package_name(eco, name)}"
                if raw_key in mctx["pkgs_raw"] or canon_key in mctx["pkgs_canon"]:
                    err(p, f"Duplicate reference_package: {raw_key!r}", code="DUPLICATE_ID")
                mctx["pkgs_raw"].add(raw_key)
                mctx["pkgs_canon"].add(canon_key)
                if eco == "system_cli":
                    mctx["system_clis"].add(name)

    app_req = manifest["app_runtime_requirements"]
    allowed_networks = {"none", "manifest_domains_only", "caller_supplied_https", "loopback_only"}
    if not _has_keys(app_req, {"filesystem", "network", "subprocess", "local_server"}):
        err("$.manifest.app_runtime_requirements", "must have exact keys: filesystem, network, subprocess, local_server")
    else:
        if not is_str_enum(app_req["filesystem"], {"none", "user_cli_paths", "app_data_dir"}):
            err("$.manifest.app_runtime_requirements.filesystem", f"Invalid filesystem: {app_req['filesystem']!r}")
        if not is_str_enum(app_req["network"], allowed_networks):
            err("$.manifest.app_runtime_requirements.network", f"Invalid network for v0.1: {app_req['network']!r}")
        else:
            mctx["app_network"] = app_req["network"]
        if not is_strict_bool(app_req["subprocess"]):
            err("$.manifest.app_runtime_requirements.subprocess", "subprocess must be strict boolean")
        else:
            mctx["app_subprocess"] = app_req["subprocess"]
        if not is_strict_bool(app_req["local_server"]):
            err("$.manifest.app_runtime_requirements.local_server", "local_server must be strict boolean")
        if mctx["app_network"] in {"none", "loopback_only"} and mctx["domains"]:
            err("$.manifest.app_runtime_requirements.network", f"network='{mctx['app_network']}' conflicts with non-empty external_domains", code="CAPABILITY_CONFLICT")

    if "local_services" in manifest:
        if mctx["app_network"] != "loopback_only":
            err("$.manifest.local_services", "local_services is allowed only when app_runtime_requirements.network == 'loopback_only'", code="CAPABILITY_CONFLICT")
        ls_list = manifest["local_services"]
        if not isinstance(ls_list, list) or not (1 <= len(ls_list) <= 8):
            err("$.manifest.local_services", "local_services must be array of 1..8 items")
        else:
            for i, svc in enumerate(ls_list):
                p = f"$.manifest.local_services[{i}]"
                if not _has_keys(svc, {"id", "protocol", "purpose"}):
                    err(p, "local_services item must have exact keys: id, protocol, purpose")
                    continue
                _check_unique_re_id(svc["id"], ID_RE, mctx["services"], f"{p}.id", f"Invalid local service id: {svc['id']!r}", "local service id", err)
                if svc["protocol"] != "http":
                    err(f"{p}.protocol", f"Invalid protocol (expected 'http'): {svc['protocol']!r}")
                if not is_str_len(svc["purpose"], 3, 120):
                    err(f"{p}.purpose", "purpose must be string 3..120 chars")
    elif mctx["app_network"] == "loopback_only":
        err("$.manifest.local_services", "network='loopback_only' requires at least one entry in manifest.local_services", code="CAPABILITY_CONFLICT")

    if not isinstance(manifest["env_vars"], list) or len(manifest["env_vars"]) > 25:
        err("$.manifest.env_vars", "env_vars must be array <=25 items")
    else:
        for i, ev in enumerate(manifest["env_vars"]):
            p = f"$.manifest.env_vars[{i}]"
            if not _has_keys(ev, {"name", "purpose", "secret", "required"}):
                err(p, "env_vars item has invalid keys")
                continue
            _check_unique_re_id(ev["name"], r"[A-Z][A-Z0-9_]{1,63}", mctx["envs"], f"{p}.name", f"Invalid env var name: {ev['name']!r}", "env_var name", err)
            if not is_str_len(ev["purpose"], 3, 200):
                err(f"{p}.purpose", "purpose must be string 3..200 chars")
            if not is_strict_bool(ev["secret"]) or not is_strict_bool(ev["required"]):
                err(p, "secret and required must be strict booleans")
    return mctx


def _validate_adaptation_slots(slots: Any, err: Any) -> dict[str, dict[str, Any]]:
    slot_meta: dict[str, dict[str, Any]] = {}
    if not isinstance(slots, list) or len(slots) > 10:
        err("$.adaptation_slots", "adaptation_slots must be array 0..10 items")
        return slot_meta
    seen_slots: set[str] = set()
    for i, slot in enumerate(slots):
        p = f"$.adaptation_slots[{i}]"
        if not _has_keys(slot, {"id", "question", "options", "default", "allow_custom", "affects"}):
            err(p, "adaptation_slot has invalid keys")
            continue
        _check_unique_re_id(slot["id"], SLOT_ID_RE, seen_slots, f"{p}.id", "adaptation_slot id invalid", "adaptation_slot id", err)
        if not is_str_len(slot["question"], 5, 200) or not is_str_len(slot["affects"], 3, 200):
            err(p, "adaptation_slot question/affects invalid")
        if not is_strict_bool(slot["allow_custom"]):
            err(f"{p}.allow_custom", "allow_custom must be strict boolean")
        if not isinstance(slot["options"], list) or not (2 <= len(slot["options"]) <= 6) or not all(is_str_len(x, 1, 80) for x in slot["options"]):
            err(f"{p}.options", "adaptation_slot options must be 2..6 strings")
        else:
            if len(set(slot["options"])) != len(slot["options"]):
                err(f"{p}.options", "adaptation_slot options must be unique in v0.1", code="DUPLICATE_ID")
            if not isinstance(slot["default"], str) or slot["default"] not in slot["options"]:
                err(f"{p}.default", f"default {slot['default']!r} must be one of options")
            elif isinstance(slot["id"], str) and is_strict_bool(slot["allow_custom"]):
                slot_meta[slot["id"]] = {"options": set(slot["options"]), "allow_custom": slot["allow_custom"]}
    return slot_meta


def _validate_workflow(
    wf: Any,
    slot_meta: dict[str, dict[str, Any]],
    err: Any,
    *,
    schema_version: str = "0.1",
) -> None:
    if not _has_keys(wf, {"user_stories", "data_model", "ui_or_interface"}):
        err("$.workflow", "workflow must have exact keys: user_stories, data_model, ui_or_interface")
        return

    if not isinstance(wf["user_stories"], list) or not (1 <= len(wf["user_stories"]) <= 12):
        err("$.workflow.user_stories", "user_stories must have 1..12 items")
    else:
        seen_us: set[str] = set()
        for i, us in enumerate(wf["user_stories"]):
            p = f"$.workflow.user_stories[{i}]"
            if not _has_keys(us, {"id", "actor", "action", "outcome"}):
                err(p, "user_story has invalid keys")
                continue
            _check_unique_re_id(us["id"], r"US-[0-9]{1,3}", seen_us, f"{p}.id", "user_story id must match US-N", "user_story id", err)
            _check_str_fields(us, p, (("actor", 2, 80), ("action", 5, 240), ("outcome", 5, 240)), err)

    if not isinstance(wf["data_model"], list) or len(wf["data_model"]) > 15:
        err("$.workflow.data_model", "data_model must be array 0..15 items")
    else:
        for i, dm in enumerate(wf["data_model"]):
            p = f"$.workflow.data_model[{i}]"
            if not _has_keys(dm, {"entity", "fields"}, {"relationships"}):
                err(p, "data_model item has invalid keys")
                continue
            if not is_str_len(dm["entity"], 2, 60):
                err(f"{p}.entity", "entity must be string 2..60 chars")
            if not isinstance(dm["fields"], list) or not (1 <= len(dm["fields"]) <= 25):
                err(f"{p}.fields", "fields must be 1..25 items")
            else:
                for j, fld in enumerate(dm["fields"]):
                    fp = f"{p}.fields[{j}]"
                    opt_field_keys = {"invariants", "values"} if schema_version == "0.2" else {"invariants"}
                    if not _has_keys(fld, {"name", "type"}, opt_field_keys):
                        err(fp, "field has invalid keys")
                        continue
                    _check_str_fields(fld, fp, (("name", 1, 60), ("type", 1, 60)), err)
                    if "invariants" in fld and not is_str_len(fld["invariants"], 0, 200):
                        err(f"{fp}.invariants", "invariants must be string <=200 chars")
                    if "values" in fld and (
                        not isinstance(fld["values"], list)
                        or not (1 <= len(fld["values"]) <= 25)
                        or not all(is_str_len(val_item, 1, 60) for val_item in fld["values"])
                    ):
                        err(f"{fp}.values", "values must be array of 1..25 strings (1..60 chars each)")
            if "relationships" in dm and (not isinstance(dm["relationships"], list) or len(dm["relationships"]) > 10 or not all(is_str_len(r, 1, 160) for r in dm["relationships"])):
                err(f"{p}.relationships", "relationships must be array <=10 strings")

    ui = wf["ui_or_interface"]
    if _has_keys(ui, {"slot", "variants"}):
        slot_id = ui["slot"]
        if not isinstance(slot_id, str) or slot_id not in slot_meta:
            err("$.workflow.ui_or_interface.slot", f"Unknown adaptation_slot id in ui_or_interface: {slot_id!r}")
        elif slot_meta[slot_id]["allow_custom"]:
            err("$.workflow.ui_or_interface.slot", f"Conditional ui_or_interface slot {slot_id!r} must have allow_custom=false")
        variants = ui["variants"]
        if not isinstance(variants, list) or not (2 <= len(variants) <= 6):
            err("$.workflow.ui_or_interface.variants", "variants must be array of 2..6 items")
        else:
            seen_opts: set[str] = set()
            for vi, v_item in enumerate(variants):
                vp = f"$.workflow.ui_or_interface.variants[{vi}]"
                if not _has_keys(v_item, {"option", "interface"}):
                    err(vp, "variant item must have exact keys: option, interface")
                    continue
                opt = v_item["option"]
                if not is_str_len(opt, 1, 80):
                    err(f"{vp}.option", "variant option must be string 1..80 chars")
                else:
                    if opt in seen_opts:
                        err(f"{vp}.option", f"Duplicate variant option: {opt!r}", code="DUPLICATE_ID")
                    seen_opts.add(opt)
                _validate_standard_interface(v_item["interface"], f"{vp}.interface", err)
            if isinstance(slot_id, str) and slot_id in slot_meta and seen_opts != slot_meta[slot_id]["options"]:
                err(
                    "$.workflow.ui_or_interface.variants",
                    f"Conditional ui_or_interface variants must match slot {slot_id!r} options exactly (expected {sorted(slot_meta[slot_id]['options'])}, got {sorted(seen_opts)}).",
                )
    else:
        _validate_standard_interface(ui, "$.workflow.ui_or_interface", err)


def _validate_gotchas(gotchas: Any, mctx: dict[str, Any], err: Any) -> None:
    if not isinstance(gotchas, list) or len(gotchas) > 25:
        err("$.gotchas", "gotchas must be array 0..25 items")
        return
    declared_envs = {f"env:{e}" for e in mctx["envs"]}
    declared_svc_refs = {f"service:{s}" for s in mctx["services"]}
    seen_g: set[str] = set()
    for i, g in enumerate(gotchas):
        p = f"$.gotchas[{i}]"
        if not _has_keys(g, {"id", "surface", "symptom", "root_cause", "rule", "manifest_refs"}):
            err(p, "gotcha has invalid keys")
            continue
        _check_unique_re_id(g["id"], r"G-[0-9]{1,3}", seen_g, f"{p}.id", "gotcha id must match G-N", "gotcha id", err)
        _check_str_fields(g, p, (("surface", 2, 120), ("symptom", 5, 300), ("root_cause", 5, 300), ("rule", 5, 400)), err)
        if not isinstance(g["manifest_refs"], list) or len(g["manifest_refs"]) > 10:
            err(f"{p}.manifest_refs", "manifest_refs must be array <=10 strings")
            continue
        for ref in g["manifest_refs"]:
            ok_ref = False
            if isinstance(ref, str) and 1 <= len(ref) <= 120:
                if ref.lower() in mctx["domains"] or ref in declared_envs or ref in mctx["pkgs_raw"] or ref in declared_svc_refs:
                    ok_ref = True
                elif ":" in ref:
                    ns, rest = ref.split(":", 1)
                    ok_ref = (
                        ns in VALID_ECOSYSTEMS
                        and is_valid_package_name(ns, rest)
                        and f"{ns}:{canonicalize_package_name(ns, rest)}" in mctx["pkgs_canon"]
                    )
            if not ok_ref:
                err(f"{p}.manifest_refs", f"Undeclared or invalid manifest_ref {ref!r} (expected declared domain, '<ecosystem>:<name>', 'env:<VAR_NAME>', or 'service:<id>', <=120 chars).", code="UNDECLARED_REF")


def _validate_sequence_fixture(
    fix: dict[str, Any],
    p: str,
    mctx: dict[str, Any],
    seen_targets: set[str],
    seq_nodes: int,
    err: Any,
    *,
    schema_version: str = "0.1",
) -> None:
    allow_float = schema_version == "0.2"
    if fix["reset"] != "fresh":
        err(f"{p}.reset", f"sequence reset must be 'fresh', got {fix['reset']!r}")
    steps = fix["steps"]
    if not isinstance(steps, list) or not (1 <= len(steps) <= 12):
        err(f"{p}.steps", "sequence steps must be array of 1..12 items")
        step_count = 0
    else:
        step_count = len(steps)
        bound_vars: set[str] = set()
        for si, st in enumerate(steps):
            sp = f"{p}.steps[{si}]"
            if not _has_keys(st, {"op", "input", "expect"}, {"inject", "bind"}):
                err(sp, "step must include op, input, expect (optional: inject, bind)")
                continue
            if not is_valid_id(st["op"]):
                err(f"{sp}.op", f"Invalid step op identifier: {st['op']!r}")
            seq_nodes += validate_data_value(st["input"], f"{sp}.input", err, allow_float=allow_float)

            if "inject" in st:
                injs = st["inject"]
                if not isinstance(st["input"], dict):
                    err(f"{sp}.inject", "inject requires step input to be a JSON object")
                if not isinstance(injs, list) or not (1 <= len(injs) <= 8):
                    err(f"{sp}.inject", "inject must be array of 1..8 items")
                else:
                    seen_inj_keys: set[str] = set()
                    for ii, inj in enumerate(injs):
                        ip = f"{sp}.inject[{ii}]"
                        if not _has_keys(inj, {"key", "from"}):
                            err(ip, "inject item must have exact keys: key, from")
                            continue
                        ik, ifrom = inj["key"], inj["from"]
                        if not is_valid_data_key(ik):
                            err(f"{ip}.key", f"Invalid inject key: {ik!r}")
                        else:
                            if ik in seen_inj_keys:
                                err(f"{ip}.key", f"Duplicate inject key {ik!r} in step", code="DUPLICATE_ID")
                            seen_inj_keys.add(ik)
                            if isinstance(st["input"], dict) and ik in st["input"]:
                                err(f"{ip}.key", f"Inject key {ik!r} collides with existing step input key")
                        if not is_valid_id(ifrom):
                            err(f"{ip}.from", f"Invalid inject source: {ifrom!r}")
                        elif ifrom not in bound_vars:
                            err(f"{ip}.from", f"Forward or unknown capture reference: {ifrom!r}")
                    if isinstance(st["input"], dict) and (len(st["input"]) + len(seen_inj_keys)) > 64:
                        err(
                            f"{sp}.inject",
                            f"Combined step input ({len(st['input'])}) + inject ({len(seen_inj_keys)}) keys exceed 64-key Data object limit",
                        )

            exps = st["expect"]
            if not isinstance(exps, list) or not (1 <= len(exps) <= 8):
                err(f"{sp}.expect", "expect must be array of 1..8 checks")
            else:
                for ei, exp in enumerate(exps):
                    ep = f"{sp}.expect[{ei}]"
                    if not _has_keys(exp, {"at", "equals"}):
                        err(ep, "expect item must have exact keys: at, equals")
                        continue
                    validate_selector(exp["at"], f"{ep}.at", err)
                    seq_nodes += validate_data_value(exp["equals"], f"{ep}.equals", err, allow_float=allow_float)

            if "bind" in st:
                binds = st["bind"]
                if not isinstance(binds, list) or not (1 <= len(binds) <= 8):
                    err(f"{sp}.bind", "bind must be array of 1..8 items")
                else:
                    for bi, bnd in enumerate(binds):
                        bp = f"{sp}.bind[{bi}]"
                        if not _has_keys(bnd, {"as", "at"}):
                            err(bp, "bind item must have exact keys: as, at")
                            continue
                        bas = bnd["as"]
                        if not is_valid_id(bas):
                            err(f"{bp}.as", f"Invalid bind name: {bas!r}")
                        else:
                            if bas in bound_vars:
                                err(f"{bp}.as", f"Duplicate capture binding name across sequence: {bas!r}", code="DUPLICATE_ID")
                            bound_vars.add(bas)
                        validate_selector(bnd["at"], f"{bp}.at", err)

    if seq_nodes > MAX_DATA_NODES_PER_SEQUENCE:
        err(p, f"Sequence aggregate Data node count ({seq_nodes}) exceeds limit {MAX_DATA_NODES_PER_SEQUENCE}")

    negs = fix["must_not_happen"]
    if not isinstance(negs, list) or not (1 <= len(negs) <= 8):
        err(f"{p}.must_not_happen", "sequence must_not_happen must be array of 1..8 structured negatives")
        return
    for ni, neg in enumerate(negs):
        np = f"{p}.must_not_happen[{ni}]"
        if not isinstance(neg, dict):
            err(np, "structured negative must be an object")
            continue
        nkeys = set(neg.keys())
        if nkeys == {"step", "parent", "absent_key"} or (schema_version == "0.2" and nkeys == {"step", "parent", "forbidden_key"}):
            key_field = "forbidden_key" if "forbidden_key" in nkeys else "absent_key"
            if not is_strict_int(neg["step"]) or not (1 <= neg["step"] <= max(step_count, 1)):
                err(f"{np}.step", f"step must be integer 1..{step_count}")
            validate_selector(neg["parent"], f"{np}.parent", err)
            if not is_valid_data_key(neg[key_field]):
                err(f"{np}.{key_field}", f"Invalid {key_field} dataKey: {neg[key_field]!r}")
        elif nkeys == {"step", "at", "differs_from"} or (schema_version == "0.2" and nkeys == {"step", "at", "forbidden_value"}):
            val_field = "forbidden_value" if "forbidden_value" in nkeys else "differs_from"
            if not is_strict_int(neg["step"]) or not (1 <= neg["step"] <= max(step_count, 1)):
                err(f"{np}.step", f"step must be integer 1..{step_count}")
            validate_selector(neg["at"], f"{np}.at", err)
            if not is_valid_scalar(neg[val_field], allow_float=allow_float):
                err(f"{np}.{val_field}", f"{val_field} must be a Scalar value")
        elif nkeys == {"calls_to", "count"}:
            neg_tkey = _validate_target(neg["calls_to"], f"{np}.calls_to", err, mctx)
            if not is_strict_int(neg["count"]) or neg["count"] != 0:
                err(f"{np}.count", "calls_to count must be exact integer 0")
            elif neg_tkey and neg_tkey in seen_targets:
                err(np, f"Contradictory fixture: target {neg_tkey!r} has scripted mock replies (>=1) and must_not_happen calls_to count=0.")
        else:
            expected_shapes = (
                "forbidden_key, absent_key, forbidden_value, differs_from, or calls_to/count=0"
                if schema_version == "0.2"
                else "absent_key, differs_from, or calls_to/count=0"
            )
            err(np, f"Invalid structured negative shape (expected {expected_shapes})")


def _check_unordered_json_limits(val: Any, path: str, err_fn: Any) -> None:
    """Ensure no array in `unordered_json` expected_output exceeds MAX_UNORDERED_JSON_ITEMS (matching verify.py)."""
    stack: list[tuple[Any, str]] = [(val, path)]
    while stack:
        cur, p = stack.pop()
        if isinstance(cur, list):
            if len(cur) > MAX_UNORDERED_JSON_ITEMS:
                err_fn(p, f"unordered_json array exceeds maximum size ({MAX_UNORDERED_JSON_ITEMS}, got {len(cur)})")
                return
            for idx, item in enumerate(cur):
                stack.append((item, f"{p}[{idx}]"))
        elif isinstance(cur, dict):
            for k_idx, sub in enumerate(cur.values()):
                stack.append((sub, f"{p}[key#{k_idx}]"))


def _validate_fixtures(
    fixtures: Any,
    mctx: dict[str, Any],
    slot_meta: dict[str, dict[str, Any]],
    err: Any,
    *,
    schema_version: str = "0.1",
) -> None:
    allow_float = schema_version == "0.2"
    if not isinstance(fixtures, list) or not (2 <= len(fixtures) <= 20):
        err("$.acceptance_fixtures", "acceptance_fixtures must be 2..20 items")
        return
    seen_f: set[str] = set()
    unconditional_count = 0
    for i, fix in enumerate(fixtures):
        p = f"$.acceptance_fixtures[{i}]"
        if not isinstance(fix, dict):
            err(p, "acceptance_fixture must be a JSON object")
            continue

        is_sequence = "steps" in fix or "reset" in fix
        if is_sequence:
            req_seq = {"id", "scenario", "evidence", "reset", "steps", "must_not_happen"}
            if not _has_keys(fix, req_seq, {"applies_when", "mocks"}):
                err(p, f"sequence fixture must include {sorted(req_seq)} (allowed: {sorted(req_seq | {'applies_when', 'mocks'})})")
                continue
        else:
            req_f = {"id", "scenario", "evidence", "operation", "comparison", "given_input", "expected_output", "must_not_happen"}
            opt_f = {"input_encoding", "applies_when", "mocks"}
            if not _has_keys(fix, req_f, opt_f):
                err(p, f"acceptance_fixture must include required keys {sorted(req_f)}")
                continue

        _check_unique_re_id(fix["id"], r"F-[0-9]{1,3}", seen_f, f"{p}.id", "fixture id must match F-N", "fixture id", err)
        if not is_str_len(fix["scenario"], 5, 240):
            err(f"{p}.scenario", "fixture scenario must be string 5..240 chars")
        if not is_str_enum(fix["evidence"], {"original_run", "contract_derived", "unspecified"}):
            err(f"{p}.evidence", f"Invalid fixture evidence: {fix['evidence']!r}")
        if "applies_when" in fix:
            aw = fix["applies_when"]
            if not _has_keys(aw, {"slot", "equals"}):
                err(f"{p}.applies_when", "applies_when must have exact keys: slot, equals")
            else:
                s_id, eq = aw["slot"], aw["equals"]
                if not isinstance(s_id, str) or s_id not in slot_meta:
                    err(f"{p}.applies_when.slot", f"Unknown slot in applies_when: {s_id!r}")
                elif slot_meta[s_id]["allow_custom"]:
                    err(f"{p}.applies_when.slot", f"applies_when slot {s_id!r} must have allow_custom=false")
                elif not isinstance(eq, str) or eq not in slot_meta[s_id]["options"]:
                    err(f"{p}.applies_when.equals", f"Invalid option {eq!r} for slot {s_id!r}")
        else:
            unconditional_count += 1

        seq_nodes = 0
        seen_targets: set[str] = set()
        if "mocks" in fix:
            mocks_list = fix["mocks"]
            if not isinstance(mocks_list, list) or not (1 <= len(mocks_list) <= 8):
                err(f"{p}.mocks", "mocks must be array of 1..8 items")
            else:
                for mi, m_obj in enumerate(mocks_list):
                    mp = f"{p}.mocks[{mi}]"
                    if not _has_keys(m_obj, {"target", "replies"}):
                        err(mp, "mock must have exact keys: target, replies")
                        continue
                    tkey = _validate_target(m_obj["target"], f"{mp}.target", err, mctx)
                    if tkey:
                        if tkey in seen_targets:
                            err(f"{mp}.target", f"Duplicate mock target: {tkey!r}", code="DUPLICATE_ID")
                        seen_targets.add(tkey)
                    replies = m_obj["replies"]
                    if not isinstance(replies, list) or not (1 <= len(replies) <= 12):
                        err(f"{mp}.replies", "mock replies must be array of 1..12 Data values")
                    else:
                        for ri, rep_val in enumerate(replies):
                            seq_nodes += validate_data_value(rep_val, f"{mp}.replies[{ri}]", err, allow_float=allow_float)

        if is_sequence:
            _validate_sequence_fixture(fix, p, mctx, seen_targets, seq_nodes, err, schema_version=schema_version)
        else:
            if not is_str_len(fix["operation"], 1, 80):
                err(f"{p}.operation", "fixture operation must be string 1..80 chars")
            if not is_str_enum(fix["comparison"], {"exact_bytes", "exact_json", "subset_json", "unordered_json"}):
                err(f"{p}.comparison", f"Invalid comparison mode: {fix['comparison']!r}")
            elif fix["comparison"] == "exact_bytes" and not isinstance(fix["expected_output"], str):
                err(f"{p}.expected_output", "exact_bytes comparison requires expected_output to be a UTF-8 string")
            elif fix["comparison"] == "unordered_json":
                _check_unordered_json_limits(fix["expected_output"], f"{p}.expected_output", err)
            if "input_encoding" in fix and not is_str_enum(fix["input_encoding"], {"utf-8", "utf-8-bom"}):
                err(f"{p}.input_encoding", f"Invalid input_encoding: {fix['input_encoding']!r}")
            if not isinstance(fix["must_not_happen"], list) or not (1 <= len(fix["must_not_happen"]) <= 8) or not all(is_str_len(x, 3, 200) for x in fix["must_not_happen"]):
                err(f"{p}.must_not_happen", "must_not_happen must be 1..8 strings (3..200 chars)")

    if unconditional_count < 2:
        err("$.acceptance_fixtures", f"v{schema_version} requires at least 2 unconditional fixtures without applies_when (found {unconditional_count}).")


def validate_schema_structure(spec: Any) -> list[dict[str, str]]:
    """Strict structural + semantic validator for canonical Ghostspec v0.1 and v0.2."""
    findings: list[dict[str, str]] = []

    def err(path: str, msg: str, code: str = "SCHEMA_ERROR") -> None:
        findings.append(_finding(code, path, msg))

    if not isinstance(spec, dict):
        err("$", f"Top-level document must be a JSON object, got {type(spec).__name__}.")
        return findings

    required_top = {
        "schema_version", "id", "title", "summary", "license", "support_policy",
        "intent", "manifest", "workflow", "gotchas", "security_invariants",
        "adaptation_slots", "acceptance_fixtures",
    }
    missing = required_top - set(spec.keys())
    extra = set(spec.keys()) - required_top
    if missing:
        err("$", f"Missing required top-level fields: {sorted(missing)}")
    if extra:
        err("$", f"Unknown top-level field(s) (fail-closed): {len(extra)} unrecognized key(s).")
    if missing:
        return findings

    sv = spec["schema_version"]
    if not isinstance(sv, str) or sv not in SUPPORTED_SCHEMA_VERSIONS:
        err("$.schema_version", f"Unsupported schema_version (expected '0.1' or '0.2'): {sv!r}")
        return findings

    if not isinstance(spec["id"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}[a-z0-9]", spec["id"]):
        err("$.id", "id must be a lowercase slug (2..64 chars).")
    if not is_str_len(spec["title"], 3, 100):
        err("$.title", "title must be string 3..100 chars.")
    if not is_str_len(spec["summary"], 10, 280):
        err("$.summary", "summary must be string 10..280 chars.")
    if not is_str_enum(spec["license"], {"CC0-1.0", "MIT", "Apache-2.0"}):
        err("$.license", f"Invalid license: {spec['license']!r}")
    if not is_str_enum(spec["support_policy"], {"none", "community", "paid"}):
        err("$.support_policy", f"Invalid support_policy: {spec['support_policy']!r}")

    intent = spec["intent"]
    if not _has_keys(intent, {"problem", "target_user", "outcomes", "non_goals"}):
        err("$.intent", "intent must have exact keys: problem, target_user, outcomes, non_goals")
    else:
        if not is_str_len(intent["problem"], 10, 600):
            err("$.intent.problem", "problem must be string 10..600 chars")
        if not is_str_len(intent["target_user"], 3, 200):
            err("$.intent.target_user", "target_user must be string 3..200 chars")
        if not isinstance(intent["outcomes"], list) or not (1 <= len(intent["outcomes"]) <= 8) or not all(is_str_len(x, 5, 200) for x in intent["outcomes"]):
            err("$.intent.outcomes", "outcomes must be 1..8 strings (5..200 chars)")
        if not isinstance(intent["non_goals"], list) or len(intent["non_goals"]) > 8 or not all(is_str_len(x, 3, 200) for x in intent["non_goals"]):
            err("$.intent.non_goals", "non_goals must be 0..8 strings (3..200 chars)")

    mctx = _validate_manifest(spec["manifest"], err)
    if mctx is None:
        return findings

    slot_meta = _validate_adaptation_slots(spec["adaptation_slots"], err)
    _validate_workflow(spec["workflow"], slot_meta, err, schema_version=sv)
    _validate_gotchas(spec["gotchas"], mctx, err)
    if not isinstance(spec["security_invariants"], list) or not (1 <= len(spec["security_invariants"]) <= 12) or not all(is_str_len(x, 5, 240) for x in spec["security_invariants"]):
        err("$.security_invariants", "security_invariants must be 1..12 strings (5..240 chars)")
    _validate_fixtures(spec["acceptance_fixtures"], mctx, slot_meta, err, schema_version=sv)
    return findings


def _check_url_span(
    raw_match: str,
    path: str,
    in_fixtures: bool,
    declared_domains: set[str],
    findings: list[dict[str, str]],
) -> None:
    raw_url = raw_match.rstrip("}")
    excess_rbrack = raw_url.count("]") - raw_url.count("[")
    if excess_rbrack > 0:
        end_i = len(raw_url)
        while excess_rbrack > 0 and end_i > 0 and raw_url[end_i - 1] == "]":
            end_i -= 1
            excess_rbrack -= 1
        raw_url = raw_url[:end_i]
    try:
        parsed_u = urllib.parse.urlsplit(raw_url)
        port_val = parsed_u.port
    except ValueError:
        findings.append(_finding("MALFORMED_URL", path, "Malformed URL syntax or invalid port."))
        return
    if parsed_u.username is not None or parsed_u.password is not None or "@" in parsed_u.netloc:
        findings.append(_finding("URL_USERINFO_FORBIDDEN", path, "URL with embedded userinfo/credentials is forbidden."))
        return
    scheme = parsed_u.scheme.lower()
    if scheme in {"file", "gopher", "ldap", "ldaps", "dict"}:
        findings.append(_finding("FORBIDDEN_URL_SCHEME", path, f"Forbidden URL scheme {scheme}://."))
        return
    if port_val is not None and not (1 <= port_val <= 65535):
        findings.append(_finding("MALFORMED_URL", path, f"URL port {port_val} out of valid range 1..65535."))
        return
    # Check raw netloc for non-ASCII BEFORE lowercasing (prevents Kelvin 'K' -> 'k' folding)
    if not parsed_u.netloc.isascii():
        findings.append(_finding("BLOCKED_DOMAIN", path, "Non-ASCII IDN URL hostnames are forbidden."))
        return
    host = (parsed_u.hostname or "").lower()
    if not host:
        findings.append(_finding("MALFORMED_URL", path, f"URL with scheme {scheme}:// is missing a valid host authority."))
        return
    if in_fixtures and is_documentation_ip(host):
        return
    reason = is_blocked_domain(host)
    if reason:
        findings.append(_finding("BLOCKED_DOMAIN", path, reason))
        return
    if in_fixtures and is_rfc2606_example(host):
        return
    if host not in declared_domains:
        findings.append(_finding("UNMANIFESTED_URL", path, f"URL host {host!r} not declared in manifest.external_domains."))


def check_decoded_hygiene_and_smuggling(spec: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    declared_domains = {
        d["domain"].lower()
        for d in spec.get("manifest", {}).get("external_domains", [])
        if isinstance(d, dict) and isinstance(d.get("domain"), str)
    }

    try:
        for path, val, is_key in iter_all_strings_and_keys(spec):
            findings.extend(check_text_hygiene(val, path))
            in_fixtures = path.startswith("$.acceptance_fixtures")
            in_sec_invariants = path.startswith("$.security_invariants")
            is_manifest_domain_field = (not is_key) and _MANIFEST_DOMAIN_PATH_RE.fullmatch(path) is not None

            for pat, desc in SENSITIVE_PATH_PATTERNS:
                if pat.search(val):
                    findings.append(_finding("SENSITIVE_HOST_PATH", path, f"Forbidden host credential/path reference ({desc})."))
            for pat, desc in EXECUTABLE_SMUGGLING_PATTERNS:
                if pat.search(val):
                    findings.append(_finding("EXECUTABLE_OR_INJECTION_SMUGGLING", path, desc))
            if LONG_BASE64_RE.search(val):
                findings.append(_finding("OPAQUE_ENCODED_BLOB", path, "Long base64-like encoded payload detected."))

            for ip_match in IPV4_RE.finditer(val):
                ip = ip_match.group(0)
                if in_fixtures and is_documentation_ip(ip):
                    continue
                if in_sec_invariants and is_allowed_ssrf_doc_literal(val, ip_match.start(), ip_match.end(), ip):
                    continue
                findings.append(_finding("RAW_IP_LITERAL", path, f"Raw IPv4 literal {ip!r} forbidden."))
            for m6 in IPV6_CANDIDATE_RE.finditer(val):
                cand = (m6.group(1) or m6.group(0)).strip("[]")
                if cand == "::" and not m6.group(1):
                    continue
                if is_ip_literal(cand):
                    ip_obj = ipaddress.ip_address(cand)
                    if ip_obj.version == 6:
                        if in_fixtures and is_documentation_ip(cand):
                            continue
                        if in_sec_invariants and is_allowed_ssrf_doc_literal(val, m6.start(), m6.end(), cand):
                            continue
                        findings.append(_finding("RAW_IP_LITERAL", path, f"Raw IPv6 literal {cand!r} forbidden."))

            if DANGEROUS_INLINE_URI_RE.search(val):
                findings.append(_finding("FORBIDDEN_URL_SCHEME", path, "Forbidden inline executable/data URI scheme detected."))

            for m in URL_RE.finditer(val):
                _check_url_span(m.group(0), path, in_fixtures, declared_domains, findings)
            for m in WWW_URL_RE.finditer(val):
                # Skip if already part of a scheme URL (e.g. https://www.example.com)
                if m.start() >= 3 and val[m.start() - 3 : m.start()] == "://":
                    continue
                _check_url_span("https://" + m.group(0), path, in_fixtures, declared_domains, findings)
            for m in PROTO_RELATIVE_URL_RE.finditer(val):
                host_cand = m.group(1).lower()
                if _is_proto_relative_host(host_cand):
                    _check_url_span("https:" + m.group(0), path, in_fixtures, declared_domains, findings)

            if not is_manifest_domain_field:
                if (not is_key) and _BARE_DOMAIN_EXEMPT_PATH_RE.fullmatch(path) is not None:
                    continue
                for m in BARE_DOMAIN_RE.finditer(val):
                    token = m.group(1).lower()
                    tld = token.rsplit(".", 1)[-1]
                    if tld in BENIGN_FILE_TLDS or tld not in SUSPICIOUS_OR_WEB_TLDS:
                        continue
                    if in_fixtures and is_rfc2606_example(token):
                        continue
                    if token in declared_domains:
                        continue
                    reason = is_blocked_domain(token)
                    findings.append(
                        _finding("BLOCKED_DOMAIN", path, reason)
                        if reason
                        else _finding("UNMANIFESTED_DOMAIN", path, f"Unmanifested domain-like reference {token!r}.")
                    )
    except ValueError as exc:
        findings.append(_finding("DEPTH_EXCEEDED", "$", str(exc)))

    return findings


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


_NO_REDIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


_TRANSIENT_HTTP_CODES = {429, 502, 503, 504}
_HTTP_WORKER_SEM = threading.BoundedSemaphore(8)


def _http_json_single_attempt(
    req: urllib.request.Request,
    deadline: float,
) -> tuple[tuple[int, Any], bool]:
    """Execute one bounded HTTPS fetch inside a thread-safe worker; returns `(result, retryable)`."""
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        return (0, {"error": "timeout"}), False
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=rem) as resp:
            chunks: list[bytes] = []
            total = 0
            limit = MAX_HTTP_RESPONSE_BYTES + 1
            read_fn = getattr(resp, "read1", resp.read)
            raw_sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
            while total < limit:
                rem_read = deadline - time.monotonic()
                if rem_read <= 0.0:
                    return (0, {"error": "timeout"}), False
                if raw_sock is not None and hasattr(raw_sock, "settimeout"):
                    try:
                        raw_sock.settimeout(rem_read)
                    except OSError:
                        pass
                chunk = read_fn(min(16_384, limit - total))
                if time.monotonic() > deadline:
                    return (0, {"error": "timeout"}), False
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
            if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                return (0, {"error": "response exceeded size limit"}), False
            return (resp.status, json.loads(raw.decode("utf-8"))), False
    except urllib.error.HTTPError as e:
        code = e.code
        e.close()
        return (code, None), code in _TRANSIENT_HTTP_CODES
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return (0, {"error": str(e)}), True
    except Exception as e:
        return (0, {"error": str(e)}), False


def http_json(url: str, data: dict[str, Any] | None = None, timeout: float = 8.0, *, max_retries: int = 1) -> tuple[int, Any]:
    """Fixed-authority bounded HTTPS JSON fetch that refuses redirects, enforcing whole-request deadline across DNS, connect, headers, and body."""
    headers = {"User-Agent": "ghostspec-validator/0.1", "Accept": "application/json"}
    body = json.dumps(data).encode("utf-8") if data is not None else None
    if body is not None:
        headers["Content-Type"] = "application/json"
    caller_timeout = float(timeout)
    if not math.isfinite(caller_timeout) or caller_timeout <= 0.0:
        return 0, {"error": "timeout"}
    deadline = time.monotonic() + caller_timeout
    last_result: tuple[int, Any] = (0, {"error": "request not attempted"})

    for attempt in range(max_retries + 1):
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return 0, {"error": "timeout"}
        # Construct Request BEFORE acquiring semaphore so invalid URLs cannot leak permits
        try:
            req = urllib.request.Request(url, data=body, headers=headers)
        except Exception as e:
            return 0, {"error": str(e)}
        if not _HTTP_WORKER_SEM.acquire(timeout=rem):
            return 0, {"error": "timeout"}
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            _HTTP_WORKER_SEM.release()
            return 0, {"error": "timeout"}
        holder: dict[str, Any] = {}

        def _worker() -> None:
            try:
                holder["out"] = _http_json_single_attempt(req, deadline)
            finally:
                _HTTP_WORKER_SEM.release()

        try:
            t = threading.Thread(target=_worker, daemon=True)
            t.start()
        except BaseException:
            # Release ONLY if thread never started (once t.start() succeeds, _worker owns release exclusively)
            _HTTP_WORKER_SEM.release()
            raise
        t.join(timeout=rem)
        if t.is_alive() or "out" not in holder:
            return 0, {"error": "timeout"}
        last_result, retryable = holder["out"]
        if retryable and attempt < max_retries and (deadline - time.monotonic()) > 1.0:
            time.sleep(min(0.4, (deadline - time.monotonic()) * 0.15))
            continue
        return last_result
    return last_result


def _parse_utc_iso(ts: str) -> dt.datetime | None:
    try:
        parsed = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


_OSV_ECOSYSTEM_MAP = {
    "npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "go": "Go",
    "rubygems": "RubyGems", "maven": "Maven", "nuget": "NuGet", "composer": "Packagist",
}
_DEPS_DEV_SYSTEM_MAP = {
    "npm": "NPM", "pypi": "PYPI", "cargo": "CARGO", "go": "GO",
    "maven": "MAVEN", "nuget": "NUGET", "rubygems": "RUBYGEMS",
}


def _extract_npm_hooks(meta: dict[str, Any], rep: dict[str, Any]) -> bool:
    if "scripts" not in meta:
        rep["install_scripts"] = []
        return True
    if isinstance(meta["scripts"], dict):
        rep["install_scripts"] = [
            k for k in ("preinstall", "install", "postinstall")
            if k in meta["scripts"] and meta["scripts"][k]
        ]
        return True
    return False


def _query_osv_advisories(
    eco: str,
    name: str,
    p_path: str,
    rep: dict[str, Any],
    findings: list[dict[str, str]],
    remaining_timeout: Any,
) -> None:
    if eco not in _OSV_ECOSYSTEM_MAP:
        rep["missing_checks"].append("osv_unmapped_for_name_only")
        return
    rep["sources_checked"].append("osv.dev")
    all_vulns: list[dict[str, Any]] = []
    mal_hits: list[str] = []
    page_token: str | None = None
    osv_ok = True
    for _ in range(3):
        rem = remaining_timeout()
        if rem <= 0.0:
            osv_ok = False
            rep["missing_checks"].append("online_deadline_exceeded")
            rep["notes"].append("Online verification deadline exceeded during OSV lookup.")
            break
        payload: dict[str, Any] = {"package": {"name": name, "ecosystem": _OSV_ECOSYSTEM_MAP[eco]}}
        if page_token:
            payload["page_token"] = page_token
        osv_status, osv_data = http_json("https://api.osv.dev/v1/query", payload, timeout=rem)
        if osv_status != 200 or not isinstance(osv_data, dict):
            osv_ok = False
            rep["missing_checks"].append("osv")
            rep["notes"].append(f"OSV lookup unavailable (status={osv_status})")
            break
        if "vulns" in osv_data:
            raw_vulns = osv_data["vulns"]
            if not isinstance(raw_vulns, list) or not all(isinstance(v, dict) for v in raw_vulns):
                osv_ok = False
                rep["missing_checks"].append("osv_malformed")
                rep["notes"].append("OSV returned malformed vulns container.")
                break
            for v in raw_vulns:
                all_vulns.append(v)
                vid = v.get("id")
                if not isinstance(vid, str) or not vid.strip():
                    osv_ok = False
                    if "osv_malformed" not in rep["missing_checks"]:
                        rep["missing_checks"].append("osv_malformed")
                elif vid.startswith("MAL-"):
                    mal_hits.append(vid)
                if "aliases" in v:
                    aliases = v["aliases"]
                    if not isinstance(aliases, list) or not all(isinstance(al, str) for al in aliases):
                        osv_ok = False
                        if "osv_malformed" not in rep["missing_checks"]:
                            rep["missing_checks"].append("osv_malformed")
                    else:
                        for al in aliases:
                            if al.startswith("MAL-") and al not in mal_hits:
                                mal_hits.append(al)
        nxt = osv_data.get("next_page_token")
        if nxt is None or nxt == "":
            page_token = None
            break
        if not isinstance(nxt, str):
            osv_ok = False
            rep["missing_checks"].append("osv_malformed")
            break
        page_token = nxt
    else:
        if page_token:
            osv_ok = False
            rep["missing_checks"].append("osv_paginated")
            rep["notes"].append("OSV response exceeded 3-page pagination budget.")

    rep["malware_advisories"] = mal_hits
    if mal_hits:
        rep["osv_checked"] = True
        rep["osv_advisories"] = len(all_vulns)
        rep["advisory_status"] = "MALWARE_HIT"
        rep["policy_result"] = "BLOCKED"
        rep["tier"] = "BLOCKED"
        findings.append(_finding("OSV_MALWARE_HIT", p_path, f"{eco}:{name} has OSV malware advisories: {mal_hits[:5]}"))
    elif osv_ok:
        rep["osv_checked"] = True
        rep["osv_advisories"] = len(all_vulns)
        rep["advisory_status"] = "ADVISORIES_FOUND" if all_vulns else "NONE_REPORTED"


def _set_missing_identity(rep: dict[str, Any]) -> None:
    rep["exists"] = False
    rep["identity_status"] = "MISSING"


def _set_confirmed_identity(rep: dict[str, Any], status: str = "REGISTRY_CONFIRMED") -> None:
    rep["exists"] = True
    rep["identity_status"] = status


def _verify_npm_identity(
    name: str,
    canon: str,
    encoded: str,
    rep: dict[str, Any],
    remaining_timeout: Any,
    rem: float,
    now: dt.datetime,
) -> bool:
    hooks_verified = False
    st, reg = http_json(f"https://registry.npmjs.org/{encoded}", timeout=rem)
    rep["sources_checked"].append("registry.npmjs.org")
    if st == 0 and isinstance(reg, dict) and reg.get("error") == "response exceeded size limit":
        rem2 = remaining_timeout()
        if rem2 <= 0.0:
            rep["missing_checks"].append("online_deadline_exceeded")
            return False
        npm_path = (
            "/".join(urllib.parse.quote(seg, safe="@") for seg in name.split("/", 1))
            if name.startswith("@") and "/" in name
            else encoded
        )
        st_l, reg_l = http_json(f"https://registry.npmjs.org/{npm_path}/latest", timeout=rem2)
        if st_l == 404:
            _set_missing_identity(rep)
        elif st_l == 200 and isinstance(reg_l, dict) and str(reg_l.get("name", "")).lower() == canon:
            _set_confirmed_identity(rep)
            rep["notes"].append("Packument exceeded 2 MiB; verified identity and install scripts via /latest (age unassessed).")
            hooks_verified = _extract_npm_hooks(reg_l, rep)
            if not hooks_verified:
                rep["missing_checks"].append("npm_hooks_metadata")
        else:
            rep["missing_checks"].append("registry_identity")
        return hooks_verified

    if st == 404:
        _set_missing_identity(rep)
    elif st == 200 and isinstance(reg, dict) and str(reg.get("name", "")).lower() == canon:
        _set_confirmed_identity(rep)
        created_s = (reg.get("time") or {}).get("created") if isinstance(reg.get("time"), dict) else None
        if isinstance(created_s, str):
            parsed_t = _parse_utc_iso(created_s)
            if parsed_t is not None:
                rep["age_days"] = (now - parsed_t).days
        latest_v = (reg.get("dist-tags") or {}).get("latest") if isinstance(reg.get("dist-tags"), dict) else None
        versions = reg.get("versions") if isinstance(reg.get("versions"), dict) else None
        if isinstance(latest_v, str) and isinstance(versions, dict) and isinstance(versions.get(latest_v), dict):
            hooks_verified = _extract_npm_hooks(versions[latest_v], rep)
        if not hooks_verified:
            rep["missing_checks"].append("npm_hooks_metadata")
    else:
        rep["missing_checks"].append("registry_identity")
    return hooks_verified


def _is_valid_nuget_index(reg: Any, canon: str) -> bool:
    return (
        isinstance(reg, dict)
        and is_strict_int(reg.get("count"))
        and reg["count"] > 0
        and isinstance(reg.get("items"), list)
        and len(reg["items"]) > 0
        and any(
            isinstance(pg, dict)
            and (
                f"/{canon}/" in str(pg.get("@id", "")).lower()
                or (
                    isinstance(pg.get("items"), list)
                    and any(
                        isinstance(it, dict)
                        and isinstance(it.get("catalogEntry"), dict)
                        and str(it["catalogEntry"].get("id", "")).lower() == canon
                        for it in pg["items"]
                    )
                )
            )
            for pg in reg["items"]
        )
    )


def _check_authoritative_registry(
    url: str,
    source: str,
    rep: dict[str, Any],
    rem: float,
    is_confirmed: Any,
    *,
    confirmed_status: str = "REGISTRY_CONFIRMED",
    miss_key: str = "registry_identity",
) -> Any | None:
    st, reg = http_json(url, timeout=rem)
    rep["sources_checked"].append(source)
    if st == 404:
        _set_missing_identity(rep)
    elif st == 200 and is_confirmed(reg):
        _set_confirmed_identity(rep, confirmed_status)
        return reg
    else:
        rep["missing_checks"].append(miss_key)
    return None


def _verify_registry_identity(
    eco: str,
    name: str,
    canon: str,
    rep: dict[str, Any],
    remaining_timeout: Any,
    now: dt.datetime,
) -> bool:
    encoded = urllib.parse.quote(name, safe="")
    hooks_verified = eco != "npm"
    rem = remaining_timeout()
    if rem <= 0.0:
        rep["missing_checks"].append("online_deadline_exceeded")
        rep["notes"].append("Online verification deadline exceeded before registry lookup.")
        return hooks_verified

    if eco == "npm":
        npm_encoded = urllib.parse.quote(name, safe="@") if name.startswith("@") and "/" in name else encoded
        return _verify_npm_identity(name, canon, npm_encoded, rep, remaining_timeout, rem, now)

    if eco == "pypi":
        reg = _check_authoritative_registry(
            f"https://pypi.org/pypi/{encoded}/json", "pypi.org", rep, rem,
            lambda r: isinstance(r, dict) and isinstance(r.get("info"), dict) and canonicalize_package_name("pypi", str(r["info"].get("name", ""))) == canon,
        )
        if reg is not None and isinstance(reg.get("releases"), dict):
            upload_times = [
                t for files in reg["releases"].values() if isinstance(files, list)
                for f in files if isinstance(f, dict) and isinstance(f.get("upload_time_iso_8601"), str)
                if (t := _parse_utc_iso(f["upload_time_iso_8601"])) is not None
            ]
            if upload_times:
                rep["age_days"] = (now - min(upload_times)).days
    elif eco == "rubygems":
        _check_authoritative_registry(
            f"https://rubygems.org/api/v1/gems/{encoded}.json", "rubygems.org", rep, rem,
            lambda r: isinstance(r, dict) and r.get("name") == name,
        )
    elif eco == "nuget":
        _check_authoritative_registry(
            f"https://api.nuget.org/v3/registration5-semver1/{urllib.parse.quote(canon, safe='')}/index.json", "api.nuget.org", rep, rem,
            lambda r: _is_valid_nuget_index(r, canon),
        )
    elif eco == "composer":
        vendor, pkg_slug = canon.split("/", 1)
        _check_authoritative_registry(
            f"https://repo.packagist.org/p2/{urllib.parse.quote(vendor, safe='')}/{urllib.parse.quote(pkg_slug, safe='')}.json", "repo.packagist.org", rep, rem,
            lambda r: (
                isinstance(r, dict) and isinstance(r.get("packages"), dict)
                and isinstance(r["packages"].get(canon), list) and len(r["packages"][canon]) > 0
                and all(isinstance(rec, dict) for rec in r["packages"][canon])
            ),
        )
    elif eco == "homebrew":
        _check_authoritative_registry(
            f"https://formulae.brew.sh/api/formula/{urllib.parse.quote(canon, safe='')}.json", "formulae.brew.sh", rep, rem,
            lambda r: isinstance(r, dict) and r.get("name") == canon,
        )
    elif eco == "spm":
        owner, repo_slug = canon.split("/", 1)
        reg = _check_authoritative_registry(
            f"https://api.github.com/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo_slug, safe='')}", "api.github.com", rep, rem,
            lambda r: isinstance(r, dict) and str(r.get("full_name", "")).lower() == canon and r.get("private") is False,
            confirmed_status="SOURCE_REPO", miss_key="source_repo_identity",
        )
        if reg is not None and isinstance(reg.get("created_at"), str):
            parsed_t = _parse_utc_iso(reg["created_at"])
            if parsed_t is not None:
                rep["age_days"] = (now - parsed_t).days
    elif eco in _DEPS_DEV_SYSTEM_MAP:
        st, reg = http_json(f"https://api.deps.dev/v3/systems/{_DEPS_DEV_SYSTEM_MAP[eco]}/packages/{encoded}", timeout=rem)
        rep["sources_checked"].append("api.deps.dev")
        pkey = reg.get("packageKey") if isinstance(reg, dict) and isinstance(reg.get("packageKey"), dict) else None
        if st == 200 and pkey is not None and str(pkey.get("system", "")).upper() == _DEPS_DEV_SYSTEM_MAP[eco] and canonicalize_package_name(eco, str(pkey.get("name", ""))) == canon:
            _set_confirmed_identity(rep, "INDEXED")
        elif st == 404:
            # Index miss is inconclusive (not an authoritative registry 404)
            rep["exists"] = None
            rep["identity_status"] = "UNKNOWN"
            rep["missing_checks"].append("indexed_identity_miss")
        else:
            rep["missing_checks"].append("indexed_identity")
    return hooks_verified


def _evaluate_package_policy(
    eco: str,
    name: str,
    p_path: str,
    rep: dict[str, Any],
    hooks_verified: bool,
    findings: list[dict[str, str]],
) -> None:
    if rep["identity_status"] == "MISSING" and rep["policy_result"] != "BLOCKED":
        rep["policy_result"] = "BLOCKED"
        rep["tier"] = "BLOCKED"
        findings.append(_finding("SLOPSQUAT_OR_MISSING_PACKAGE", p_path, f"{eco} package {name!r} not found at authoritative source."))

    if rep["policy_result"] == "BLOCKED":
        return

    age = rep["age_days"]
    if rep["exists"] is True and age is not None and age < 30 and rep["install_scripts"]:
        rep["policy_result"] = "BLOCKED"
        rep["tier"] = "BLOCKED"
        findings.append(_finding("YOUNG_PACKAGE_WITH_INSTALL_HOOK", p_path, f"{eco}:{name} <30d old with install hooks."))
    elif rep["exists"] is None or (eco in _OSV_ECOSYSTEM_MAP and not rep["osv_checked"]) or not hooks_verified:
        rep["policy_result"] = "INCOMPLETE"
        rep["tier"] = "UNKNOWN"
        findings.append(_finding("PACKAGE_VERIFICATION_UNAVAILABLE", p_path, f"{eco}:{name} verification incomplete ({rep['missing_checks']}).", severity="WARN"))
    elif (
        rep["identity_status"] == "REGISTRY_CONFIRMED"
        and eco in {"npm", "pypi"}
        and age is not None
        and age >= 365
        and not rep["install_scripts"]
        and not rep["malware_advisories"]
        and rep["advisory_status"] == "NONE_REPORTED"
    ):
        rep["policy_result"] = "ALLOW_NAME_ONLY"
        rep["tier"] = "TIER_A_NAME_ONLY"
    else:
        rep["policy_result"] = "REVIEW_REQUIRED"
        rep["tier"] = "TIER_B"
        findings.append(_finding("TIER_B_PACKAGE_GATE", p_path, f"{eco}:{name} ({rep['identity_status']}, advisories={rep['advisory_status']}) requires explicit adopter approval.", severity="WARN"))


def verify_packages_online(
    spec: dict[str, Any],
    *,
    deadline_secs: float = MAX_ONLINE_DEADLINE_SECS,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Verify bare package names via fixed public authorities + OSV.dev. Separates identity, advisory, and policy."""
    pkg_reports: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    checked_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    deadline = time.monotonic() + max(1.0, float(deadline_secs))

    def _remaining_timeout() -> float:
        rem = deadline - time.monotonic()
        return 0.0 if rem <= 0.05 else min(8.0, rem)

    for idx, pkg in enumerate(spec.get("manifest", {}).get("reference_packages", [])):
        eco = pkg["ecosystem"]
        name = pkg["name"]
        canon = canonicalize_package_name(eco, name)
        p_path = f"$.manifest.reference_packages[{idx}]"
        rep: dict[str, Any] = {
            "ecosystem": eco, "name": name, "canonical_name": canon,
            "identity_status": "UNKNOWN", "advisory_status": "UNASSESSED",
            "policy_result": "INCOMPLETE", "tier": "UNKNOWN",
            "exists": None, "age_days": None,
            "osv_checked": False, "osv_advisories": None,
            "malware_advisories": [], "install_scripts": [],
            "sources_checked": [], "missing_checks": [],
            "checked_at": checked_at, "notes": [],
        }

        if eco == "system_cli":
            rep.update({"identity_status": "HOST_CLI", "advisory_status": "INAPPLICABLE", "policy_result": "HOST_CLI_SIGN_OFF", "tier": "HOST_CLI"})
            rep["notes"].append("Host CLI binary (not registry-verified): requires explicit adopter approval.")
            findings.append(_finding("HOST_CLI_SIGN_OFF", p_path, f"Host CLI binary system_cli:{name} is not registry-verified and requires explicit adopter approval.", severity="WARN"))
            pkg_reports.append(rep)
            continue

        _query_osv_advisories(eco, name, p_path, rep, findings, _remaining_timeout)
        hooks_verified = _verify_registry_identity(eco, name, canon, rep, _remaining_timeout, dt.datetime.now(dt.timezone.utc))
        _evaluate_package_policy(eco, name, p_path, rep, hooks_verified, findings)
        pkg_reports.append(rep)

    return pkg_reports, findings


def validate_bytes_full(
    raw: bytes,
    *,
    exceeded: bool = False,
    online: bool = False,
    file_label: str = "<memory>",
    reported_bytes: int | None = None,
) -> dict[str, Any]:
    sha256 = hashlib.sha256(raw).hexdigest() if not exceeded else "UNHASHED_OVERSIZED"
    text, findings = check_raw_bytes(raw, exceeded, reported_bytes=reported_bytes)

    parsed_ok = False
    spec: Any = None
    if text is not None and not any(f["severity"] == "BLOCK" for f in findings):
        try:
            spec = load_json_strict(text)
            check_json_budget(spec)
            parsed_ok = True
        except Exception as exc:
            msg = str(exc)
            code = "DEPTH_EXCEEDED" if "nesting depth" in msg.lower() else "INVALID_JSON"
            if "Duplicate JSON key" in msg:
                safe_msg = "Duplicate JSON object key is forbidden."
            elif "Non-standard JSON constant" in msg or "Non-finite JSON number" in msg:
                safe_msg = "Non-finite JSON number or constant is forbidden."
            elif "exponent out of supported range" in msg:
                safe_msg = "JSON number exponent is outside the supported range (-1000..308)."
            elif code == "DEPTH_EXCEEDED" or "node count" in msg.lower():
                safe_msg = msg
            else:
                safe_msg = "Invalid JSON syntax or structure."
            findings.append({"severity": "BLOCK", "code": code, "path": "$", "message": safe_msg})

    pkg_reports: list[dict[str, Any]] = []
    minified_bytes: int | None = None
    local_status = "FAIL"
    if parsed_ok:
        try:
            minified_bytes = len(
                dumps_json_exact(spec, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            )
        except (TypeError, ValueError, UnicodeEncodeError):
            minified_bytes = None
        if minified_bytes is not None and minified_bytes > MAX_MINIFIED_SPEC_BYTES:
            findings.append(
                _finding(
                    "SIZE_EXCEEDED",
                    "$",
                    f"Spec minified size is {minified_bytes} bytes, exceeding the {MAX_MINIFIED_SPEC_BYTES}-byte "
                    f"minified limit by {minified_bytes - MAX_MINIFIED_SPEC_BYTES} bytes.",
                )
            )
        findings.extend(validate_schema_structure(spec))
        if isinstance(spec, dict) and not any(f["code"] in {"SCHEMA_ERROR", "DUPLICATE_ID"} for f in findings):
            findings.extend(check_decoded_hygiene_and_smuggling(spec))
        local_status = "PASS" if not any(f["severity"] == "BLOCK" for f in findings) else "FAIL"
        if online and local_status == "PASS" and isinstance(spec, dict):
            pkg_reports, pkg_findings = verify_packages_online(spec)
            findings.extend(pkg_findings)

    blocked = [f for f in findings if f["severity"] == "BLOCK"]
    warns = [f for f in findings if f["severity"] == "WARN"]
    findings_truncated = len(findings) > MAX_VALIDATION_FINDINGS
    if findings_truncated:
        keep_n = MAX_VALIDATION_FINDINGS - 1
        omitted = len(findings) - keep_n
        findings = findings[:keep_n]
        findings.append({
            "severity": "WARN",
            "code": "FINDINGS_TRUNCATED",
            "path": "$",
            "message": f"{omitted} additional finding(s) omitted (cap={MAX_VALIDATION_FINDINGS}).",
        })
    online_incomplete = bool(online and not blocked and any(pr.get("policy_result") == "INCOMPLETE" for pr in pkg_reports))
    status = "FAIL" if blocked else ("INCOMPLETE" if online_incomplete else "PASS")
    byte_count = reported_bytes if (exceeded and reported_bytes is not None) else len(raw)
    return {
        "file": file_label, "sha256": sha256, "bytes": byte_count, "minified_bytes": minified_bytes,
        "status": status, "local_status": local_status, "block_count": len(blocked), "warn_count": len(warns),
        "online_incomplete": online_incomplete,
        "findings": findings, "package_reports": pkg_reports,
        "_spec": spec if status == "PASS" else None,
        "_raw_bytes": raw if status == "PASS" else None,
    }


def validate_file_full(path_str: str, online: bool = False) -> dict[str, Any]:
    try:
        raw, exceeded, actual_size = _read_bounded_with_size(path_str)
    except OSError as exc:
        return {
            "file": path_str, "sha256": "UNREADABLE", "bytes": 0, "minified_bytes": None,
            "status": "FAIL", "local_status": "FAIL",
            "block_count": 1, "warn_count": 0, "online_incomplete": False,
            "findings": [{"severity": "BLOCK", "code": "IO_ERROR", "path": "$", "message": str(exc)}],
            "package_reports": [], "_spec": None, "_raw_bytes": None,
        }
    return validate_bytes_full(
        raw, exceeded=exceeded, online=online, file_label=path_str, reported_bytes=actual_size
    )
