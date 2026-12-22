"""Hash-pinned, bounded, redirect-refusing HTTPS download of a hosted spec to a new local file.

`fetch` never parses or validates the downloaded JSON: it only enforces the URL policy, the
`MAX_SPEC_BYTES` cap, and the caller-supplied SHA-256 pin, then commits the exact bytes atomically.
`ghostspec validate` remains the offline ingress gate for the written file.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import math
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from ._fs import write_atomic_file_nofollow
from .validator import _NO_REDIRECT_OPENER, BLOCKED_TLDS, MAX_RAW_SPEC_BYTES, is_ip_literal

DEFAULT_FETCH_TIMEOUT_SECS = 15.0
MAX_FETCH_TIMEOUT_SECS = 120.0
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_DNS_LABEL_RE = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_TLD_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")
_PRINTABLE_ASCII_RE = re.compile(r"[\x21-\x7e]+")


def normalize_sha256(value: str) -> str:
    """Return the lowercase 64-hex digest or raise ValueError."""
    digest = (value or "").strip().lower()
    if digest.startswith("sha256:"):
        digest = digest[len("sha256:"):]
    if not _SHA256_RE.fullmatch(digest):
        raise ValueError("--sha256 must be exactly 64 hexadecimal characters.")
    return digest


def check_fetch_url(url: str) -> str:
    """Enforce the lexical fetch URL policy and return the hostname.

    https only; no userinfo; default port only; DNS hostname with an alphabetic TLD (refuses every
    IP literal, including inet_aton shorthand like `127.1` or `0x7f000001`); no internal TLDs.
    DNS resolution to private/loopback/link-local/CGNAT IPs is separately checked before connecting.
    """
    if not isinstance(url, str) or not _PRINTABLE_ASCII_RE.fullmatch(url):
        raise ValueError("URL must be printable ASCII without whitespace.")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() != "https":
        raise ValueError(f"Only https:// URLs are allowed (got scheme {parts.scheme or '(none)'!r}).")
    netloc = parts.netloc
    if not netloc:
        raise ValueError("URL has no host.")
    if "@" in netloc:
        raise ValueError("URLs with embedded credentials (user@host) are not allowed.")
    if netloc.startswith("["):
        raise ValueError(f"IP-literal hosts are not allowed: {netloc!r}. Use the publisher's DNS hostname.")
    host = netloc
    if ":" in netloc:
        host, _, port = netloc.rpartition(":")
        if port != "443":
            raise ValueError(f"Non-default port {port!r} is not allowed; use https://<host>/ on port 443.")
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if len(host) > 253:
        raise ValueError(f"Host {host!r} exceeds maximum DNS hostname length (253).")
    if is_ip_literal(host):
        raise ValueError(f"IP-literal hosts are not allowed: {host!r}. Use the publisher's DNS hostname.")
    labels = host.split(".")
    if len(labels) < 2 or not all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in labels) or not _TLD_RE.fullmatch(labels[-1]):
        raise ValueError(f"Host {host!r} is not a public DNS hostname.")
    if labels[-1] in BLOCKED_TLDS:
        raise ValueError(f"Internal/private TLD (.{labels[-1]}) is not allowed: {host!r}")
    return host


def _redirect_host(location: str | None, fallback_host: str) -> str:
    if not location:
        return "(no Location header)"
    try:
        target = urllib.parse.urlsplit(location.strip())
        host = target.hostname or fallback_host
    except ValueError:
        return "(unparseable Location header)"
    return host if _PRINTABLE_ASCII_RE.fullmatch(host) and len(host) <= 253 else "(non-printable host)"


def _check_resolved_host_public(host: str) -> None:
    """Reject DNS resolutions pointing to non-public (private, loopback, link-local, CGNAT, or reserved) IPs."""
    if not host:
        raise ValueError("URL has no host.")
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Download failed: could not resolve host {host!r}: {exc}") from None
    for _fam, _stype, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        check_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip
        if (
            check_ip.is_private
            or check_ip.is_loopback
            or check_ip.is_link_local
            or check_ip.is_multicast
            or check_ip.is_reserved
            or check_ip.is_unspecified
            or (check_ip.version == 4 and check_ip in _CGNAT_NET)
        ):
            raise ValueError(f"Host {host!r} resolved to non-public IP address {ip_str!r}; refused.")


def download_bounded(
    url: str,
    *,
    timeout: float,
    opener: Any = None,
    max_bytes: int = MAX_RAW_SPEC_BYTES,
) -> bytes:
    """GET `url` with a plain User-Agent, refusing proxies, redirects, non-200 statuses, and bodies over `max_bytes`.

    Does not check the lexical URL policy; callers go through `check_fetch_url` first.
    """
    use_default_opener = opener is None
    opener = _NO_REDIRECT_OPENER if use_default_opener else opener
    deadline = time.monotonic() + timeout
    req = urllib.request.Request(url, headers={"User-Agent": f"ghostspec/{__version__}"}, method="GET")
    req_host = urllib.parse.urlsplit(url).hostname or ""
    if use_default_opener:
        _check_resolved_host_public(req_host)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status != 200:
                raise ValueError(f"Server returned HTTP {status}; expected 200.")
            clen = resp.headers.get("Content-Length") if getattr(resp, "headers", None) is not None else None
            if clen is not None and clen.strip().isdigit() and int(clen) > max_bytes:
                raise ValueError(f"Response Content-Length {int(clen)} exceeds the {max_bytes}-byte spec limit.")
            read_fn = getattr(resp, "read1", resp.read)
            raw_sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
            chunks: list[bytes] = []
            total = 0
            limit = max_bytes + 1
            while total < limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise ValueError(f"Download timed out after {timeout:g}s.")
                if raw_sock is not None and hasattr(raw_sock, "settimeout"):
                    try:
                        raw_sock.settimeout(remaining)
                    except OSError:
                        pass
                chunk = read_fn(min(16_384, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Response exceeds the {max_bytes}-byte spec limit; aborted at {max_bytes + 1} bytes.")
            if time.monotonic() > deadline:
                raise ValueError(f"Download timed out after {timeout:g}s.")
            return b"".join(chunks)
    except urllib.error.HTTPError as exc:
        code = exc.code
        location = exc.headers.get("Location") if exc.headers is not None else None
        exc.close()
        if 300 <= code < 400:
            raise ValueError(
                f"Redirect refused (HTTP {code}) to host {_redirect_host(location, req_host)!r}; not followed. "
                "Ask the publisher for the final https:// URL."
            ) from None
        raise ValueError(f"Server returned HTTP {code}; expected 200.") from None
    except urllib.error.URLError as exc:
        raise ValueError(f"Download failed: {exc.reason}") from None
    except TimeoutError:
        raise ValueError(f"Download timed out after {timeout:g}s.") from None
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError(f"Download failed: {exc}") from None


def fetch_spec(
    url: str,
    sha256: str,
    out_path: str | Path,
    *,
    timeout: float = DEFAULT_FETCH_TIMEOUT_SECS,
    force: bool = False,
    opener: Any = None,
) -> dict[str, Any]:
    """Download `url`, require its SHA-256 to equal `sha256`, and atomically write the exact bytes (0644)."""
    expected = normalize_sha256(sha256)
    check_fetch_url(url)
    if not math.isfinite(timeout) or timeout <= 0.0 or timeout > MAX_FETCH_TIMEOUT_SECS:
        raise ValueError(f"--timeout must be > 0 and <= {MAX_FETCH_TIMEOUT_SECS:g} seconds.")
    dst = Path(out_path)
    # Fail fast before any network I/O; the atomic commit below re-checks authoritatively.
    if not force and (dst.exists() or dst.is_symlink()):
        raise ValueError(f"Destination {dst} already exists (pass --force to replace).")

    data = download_bounded(url, timeout=timeout, opener=opener)
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ValueError(f"SHA-256 mismatch: expected {expected}, got {actual} ({len(data)} bytes). Nothing written.")

    write_atomic_file_nofollow(dst, data, mode=0o644, force=force, create_parents=True, prefix=".ghostspec-fetch-")
    return {
        "status": "FETCHED",
        "url": url,
        "destination": str(dst),
        "bytes": len(data),
        "sha256": actual,
    }
