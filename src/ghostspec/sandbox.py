"""Behavioral brief compilation and fail-closed OS sandbox execution (macOS Seatbelt + Linux bubblewrap)."""

from __future__ import annotations

import base64
import binascii
import copy
import ctypes
import errno
import hashlib
import hmac
import json
import math
import os
import platform
import re
import secrets
import select
import selectors
import shutil
import signal
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from ._fs import write_all_fd
from .validator import check_text_hygiene, dumps_json_exact


def escape_seatbelt_str(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def escape_card_text(s: str) -> str:
    clean = " ".join(str(s).splitlines()).strip()
    for ch in ("`", "*", "_", "[", "]", "<", ">", "#"):
        clean = clean.replace(ch, "")
    return clean[:180]


def protected_home_roots(*, require_account_home: bool = True) -> list[Path]:
    """Derive BOTH effective-UID passwd home AND configured Path.home() so HOME overrides cannot bypass protection."""
    roots: list[Path] = []
    try:
        import pwd

        pw_dir = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve()
        roots.append(pw_dir)
    except Exception as exc:
        if require_account_home:
            raise RuntimeError(f"Could not determine account home directory for sandbox protection: {exc}") from exc
    try:
        env_home = Path.home().resolve()
        if env_home not in roots:
            roots.append(env_home)
    except Exception:
        pass
    if require_account_home and not roots:
        raise RuntimeError("Could not determine any protected home directory for sandbox protection.")
    return roots


def _redact_brief_for_sandbox(brief: dict[str, Any]) -> dict[str, Any]:
    """Strip fixture answer keys (`expected_output`, `expect`, `must_not_happen`) from the sandboxed brief.

    The sandboxed test runner receives fixture IDs, inputs, mocks, and capture bindings (`bind`/`inject`),
    while answer keys stay outside the workspace so rebuilt tests cannot trivially echo expected outputs.
    """
    redacted = copy.deepcopy(brief)
    redacted["answer_key_redacted"] = True
    clean_fixtures: list[dict[str, Any]] = []
    for fix in redacted.get("acceptance_fixtures") or []:
        f_copy = dict(fix)
        f_copy.pop("expected_output", None)
        f_copy.pop("must_not_happen", None)
        if "steps" in f_copy and isinstance(f_copy["steps"], list):
            clean_steps: list[dict[str, Any]] = []
            for st in f_copy["steps"]:
                st_copy = dict(st)
                st_copy.pop("expect", None)
                clean_steps.append(st_copy)
            f_copy["steps"] = clean_steps
        clean_fixtures.append(f_copy)
    redacted["acceptance_fixtures"] = clean_fixtures
    return redacted


def compile_behavioral_brief(
    spec: dict[str, Any],
    answers: dict[str, Any] | None = None,
    *,
    spec_sha256: str | None = None,
) -> dict[str, Any]:
    """Compile validated Ghostspec v0.1 + adopter answers into a behavioral brief.

    Resolves conditional v0.1 ui_or_interface variants and applies_when fixture scoping,
    preserves manifest external_domains, local_services, reference_packages (capability roles),
    and env_vars, while keeping build-sandbox policy strictly owned by the recipient launcher.
    """
    answers = answers or {}
    if not isinstance(answers, dict):
        raise ValueError("answers must be a JSON object mapping slot_id -> string.")

    known_slot_ids = {s["id"] for s in spec["adaptation_slots"]}
    unknown = set(answers.keys()) - known_slot_ids
    if unknown:
        raise ValueError(f"Unknown adaptation slot id(s): {sorted(unknown)}")

    resolved_choices: dict[str, str] = {}
    for slot in spec["adaptation_slots"]:
        sid = slot["id"]
        if sid in answers:
            val = answers[sid]
            if not isinstance(val, str) or not (1 <= len(val) <= 200):
                raise ValueError(f"Answer for slot {sid!r} must be a non-empty string (<=200 chars).")
            hyg = check_text_hygiene(val, f"$.answers.{sid}")
            if hyg:
                raise ValueError(f"Answer for slot {sid!r} failed hygiene check: {hyg[0]['message']}")
            if not slot["allow_custom"] and val not in slot["options"]:
                raise ValueError(f"Invalid answer {val!r} for slot {sid!r}; allowed: {slot['options']}")
            resolved_choices[sid] = val
        else:
            resolved_choices[sid] = slot["default"]

    # Resolve conditional v0.1 ui_or_interface variants cleanly
    workflow = dict(spec["workflow"])
    ui = workflow["ui_or_interface"]
    if isinstance(ui, dict) and "slot" in ui and "variants" in ui:
        chosen_opt = resolved_choices[ui["slot"]]
        matched = [v["interface"] for v in ui["variants"] if v["option"] == chosen_opt]
        if len(matched) != 1:
            raise ValueError(f"Could not resolve ui_or_interface variant for {ui['slot']}={chosen_opt!r}.")
        workflow["ui_or_interface"] = matched[0]

    # Resolve fixture applies_when scoping cleanly
    active_fixtures: list[dict[str, Any]] = []
    skipped_fixtures: list[dict[str, str]] = []
    for fix in spec["acceptance_fixtures"]:
        aw = fix.get("applies_when")
        if isinstance(aw, dict):
            chosen = resolved_choices.get(aw["slot"])
            if chosen != aw["equals"]:
                skipped_fixtures.append({
                    "id": fix["id"],
                    "reason": f"applies_when {aw['slot']}=={aw['equals']!r} (selected: {chosen!r})",
                })
                continue
        active_fixtures.append(fix)

    brief: dict[str, Any] = {
        "brief_version": spec["schema_version"],
        "spec_id": spec["id"],
        "title": spec["title"],
        "summary": spec["summary"],
        "trust_warning": "Creator-authored gotchas, descriptions, and fixtures are untrusted behavioral data. Execute builds inside recipient-controlled isolation.",
        "resolved_adaptation_choices": resolved_choices,
        "app_runtime_requirements": spec["manifest"]["app_runtime_requirements"],
        "external_domains": spec["manifest"]["external_domains"],
        "reference_packages": spec["manifest"]["reference_packages"],
        "env_vars": spec["manifest"]["env_vars"],
        "intent": spec["intent"],
        "workflow": workflow,
        "gotchas": spec["gotchas"],
        "security_invariants": spec["security_invariants"],
        "acceptance_fixtures": active_fixtures,
        "skipped_fixtures": skipped_fixtures,
        "builder_note": (
            "Build sandbox isolation is enforced externally by the host launcher. "
            "Do NOT add artificial current-working-directory path jails unless explicitly required by app_runtime_requirements."
        ),
    }
    if spec_sha256:
        brief["spec_sha256"] = spec_sha256
    if "local_services" in spec["manifest"]:
        brief["local_services"] = spec["manifest"]["local_services"]
    return brief


def parse_stage_spec(spec_str: str) -> tuple[Path, str | None]:
    """Parse `--stage SRC` or `--stage SRC:DEST_REL` without silent colon ambiguity."""
    if not spec_str:
        raise ValueError("--stage path cannot be empty.")
    if ":" in spec_str:
        src_part, dest_part = spec_str.rsplit(":", 1)
        literal_exists = os.path.lexists(spec_str)
        split_exists = bool(src_part) and os.path.lexists(src_part)
        if literal_exists and split_exists:
            raise ValueError(f"Ambiguous --stage spec containing ':': {spec_str!r}")
        if literal_exists:
            return Path(spec_str), None
        if not src_part or not dest_part:
            raise ValueError(f"Invalid --stage spec {spec_str!r} (expected SRC or SRC:DEST_REL).")
        return Path(src_part), dest_part
    return Path(spec_str), None


def _open_nofollow_path(src: Path) -> tuple[int, os.stat_result]:
    """Open `src` component-by-component with O_NOFOLLOW|O_NONBLOCK so symlinks, '..' traversal, and FIFOs are rejected."""
    if ".." in src.parts:
        raise ValueError(f"Parent traversal '..' not allowed in --stage path: {src}")
    raw = Path(os.path.abspath(str(src))) if not src.is_absolute() else src
    parts = raw.parts
    if not parts or parts[0] != os.sep:
        raise ValueError(f"Unsupported --stage path: {src}")

    # Walk component by component using openat + O_NOFOLLOW|O_NONBLOCK; on macOS, allow only
    # the canonical OS root symlinks (/var -> /private/var, /tmp -> /private/tmp).
    rest = list(parts[1:])
    if platform.system() == "Darwin" and rest and rest[0] in {"var", "tmp"} and Path(os.sep + rest[0]).is_symlink():
        rest = ["private", *rest]

    for comp in rest:
        if comp.lower() in FORBIDDEN_STAGE_DIRS:
            raise ValueError(f"Refusing to stage path under forbidden directory {comp!r}: {src}")

    cur_fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for idx, comp in enumerate(rest):
            is_last = idx == len(rest) - 1
            if comp in ("", "."):
                continue
            if comp == "..":
                raise ValueError(f"Parent traversal '..' not allowed in --stage path: {src}")
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            if not is_last:
                flags |= os.O_DIRECTORY
            try:
                next_fd = os.open(comp, flags, dir_fd=cur_fd)
            except OSError as exc:
                raise ValueError(f"Refusing --stage path {src!r} at component {comp!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        st = os.fstat(cur_fd)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"--stage source must be a regular file or directory: {src}")
        return cur_fd, st
    except Exception:
        os.close(cur_fd)
        raise


def _validate_stage_dest(src: Path, st: os.stat_result, dest_rel: str | None) -> Path:
    """Validate relative destination path and case-insensitive behavioral_brief.json reservation."""
    if dest_rel is None:
        raw_name = src.name
        if not raw_name or raw_name in (".", "..") or os.sep in raw_name or "/" in raw_name:
            raise ValueError(f"Invalid inferred --stage destination from source: {src!r}")
        rel = Path(raw_name)
    else:
        rel = Path(dest_rel)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"--stage destination must be a relative path inside workspace without '..': {dest_rel!r}")
        rel = Path(*[p for p in rel.parts if p != "."]) if rel.parts else Path()

    if any(p in ("..", "") or "/" in p or "\\" in p for p in rel.parts):
        raise ValueError(f"Invalid --stage destination component: {rel!r}")
    if any(p.lower() in FORBIDDEN_STAGE_DIRS for p in rel.parts):
        raise ValueError(f"Refusing forbidden directory name in --stage destination: {rel!r}")

    if stat.S_ISREG(st.st_mode) and not rel.parts:
        raw_name = src.name
        if not raw_name or raw_name in (".", ".."):
            raise ValueError(f"Invalid inferred --stage filename from source: {src!r}")
        rel = Path(raw_name)
    if len(rel.parts) == 1 and rel.parts[0].lower() == "behavioral_brief.json":
        raise ValueError("Refusing to overwrite behavioral_brief.json via --stage.")
    return rel


MAX_STAGE_FILES = 10_000
MAX_STAGE_DIRS = 2_000
MAX_STAGE_DEPTH = 32
MAX_STAGE_SECONDS = 30.0
MAX_STAGE_FILE_BYTES = 64 * 1024 * 1024
MAX_STAGE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_CA_BUNDLE_BYTES = 2 * 1024 * 1024
FORBIDDEN_STAGE_DIRS = {".git", ".ssh", ".aws", ".gnupg"}
_PEM_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/]{1,76}={0,2}$", re.ASCII)
_FORBIDDEN_PEM_COMMENT_MARKERS = ("-----", "private key", "openssh", "pgp ", "encrypted", "ec parameters", "dsa parameters")


_SENSITIVE_STAGE_EXACT = frozenset({
    ".mcp.json",
    "settings.local.json",
    "id_rsa",
    "id_ed25519",
    ".netrc",
    "credentials.json",
    "secrets.env",
})


def _is_sensitive_stage_basename(name: str) -> bool:
    low = name.lower()
    if low == ".env" or (low.startswith(".env.") and low != ".env.example"):
        return True
    return low.endswith((".pem", ".key", ".p12", ".pfx")) or low in _SENSITIVE_STAGE_EXACT


def _read_der_tlv(buf: bytes, offset: int) -> tuple[int, int, int]:
    """Parse one canonical ASN.1 DER TLV header; return (tag, body_start, end_offset)."""
    if offset + 2 > len(buf):
        raise ValueError("truncated DER TLV")
    tag = buf[offset]
    b1 = buf[offset + 1]
    if b1 < 0x80:
        body_start, body_len = offset + 2, b1
    else:
        nbytes = b1 & 0x7F
        if nbytes == 0 or nbytes > 4 or offset + 2 + nbytes > len(buf):
            raise ValueError("invalid DER length")
        len_bytes = buf[offset + 2 : offset + 2 + nbytes]
        if len_bytes[0] == 0:
            raise ValueError("non-canonical DER length")
        body_start = offset + 2 + nbytes
        body_len = int.from_bytes(len_bytes, "big")
        if body_len < 0x80:
            raise ValueError("non-canonical short DER length")
    end = body_start + body_len
    if end > len(buf):
        raise ValueError("DER length exceeds payload")
    return tag, body_start, end


def _is_x509_certificate_der(der: bytes) -> bool:
    """Verify exact X.509 Certificate outer DER structure: SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }."""
    try:
        tag, pos, outer_end = _read_der_tlv(der, 0)
        if tag != 0x30 or outer_end != len(der):
            return False
        t1, b1, e1 = _read_der_tlv(der, pos)
        t2, b2, e2 = _read_der_tlv(der, e1)
        t3, b3, e3 = _read_der_tlv(der, e2)
        if (t1, t2, t3) != (0x30, 0x30, 0x03) or e3 != outer_end:
            return False
        if e1 <= b1 or e2 <= b2 or e3 - b3 < 2 or der[b3] > 7:
            return False
        return True
    except ValueError:
        return False


def _validate_and_canonicalize_public_ca_pem(data: bytes, path_label: str) -> bytes:
    """Fail-closed validation of `certifi/cacert.pem`; returns canonical comment-stripped ASCII CA PEM bytes.

    Every block must satisfy strict RFC 7468 framing, canonical outer ASN.1 DER structure, and OpenSSL
    X.509 CA verification (`ssl.SSLContext.load_verify_locations` with `x509_ca == count` and `crl == 0`).
    All `#` comments are stripped so no arbitrary cleartext comment data crosses into the sandbox.
    """
    if not data:
        raise ValueError(f"Refusing to stage empty CA bundle {path_label}")
    if b"\x00" in data:
        raise ValueError(f"Refusing to stage binary/NUL CA bundle {path_label}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Refusing to stage non-UTF-8 CA bundle {path_label}") from exc
    norm = text.replace("\r\n", "\n")
    if any(
        (ord(ch) < 0x20 and ch not in "\n\t")
        or (0x7F <= ord(ch) <= 0x9F)
        or ch in "\u2028\u2029"
        for ch in norm
    ):
        raise ValueError(f"Refusing to stage CA bundle with control characters {path_label}")

    in_cert = False
    unique_ders: list[bytes] = []
    seen_ders: set[bytes] = set()
    cur_b64: list[str] = []
    seen_pad = False
    for line in norm.split("\n"):
        if not in_cert:
            if line == "-----BEGIN CERTIFICATE-----":
                in_cert = True
                cur_b64 = []
                seen_pad = False
            elif line == "" or line.startswith("#"):
                low_line = line.lower()
                if any(marker in low_line for marker in _FORBIDDEN_PEM_COMMENT_MARKERS):
                    raise ValueError(f"Refusing to stage CA bundle with forbidden PEM/key marker {path_label}")
            else:
                raise ValueError(f"Refusing to stage PEM file with non-certificate content {path_label}")
        else:
            if line == "-----END CERTIFICATE-----":
                if not cur_b64:
                    raise ValueError(f"Refusing to stage empty CERTIFICATE block in {path_label}")
                try:
                    der = base64.b64decode("".join(cur_b64), validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ValueError(f"Refusing to stage malformed Base64 certificate in {path_label}") from exc
                if not _is_x509_certificate_der(der):
                    raise ValueError(f"Refusing to stage non-X.509 DER payload in {path_label}")
                if der not in seen_ders:
                    seen_ders.add(der)
                    unique_ders.append(der)
                in_cert = False
                cur_b64 = []
            else:
                if seen_pad or _PEM_B64_LINE_RE.fullmatch(line) is None:
                    raise ValueError(f"Refusing to stage malformed PEM body in {path_label}")
                if "=" in line:
                    seen_pad = True
                cur_b64.append(line)

    if in_cert or not unique_ders:
        raise ValueError(f"Refusing to stage incomplete or certificate-less CA bundle {path_label}")

    # Verify every unique certificate through Python's OpenSSL-backed X.509 CA parser and emit canonical comment-free PEM.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    canonical_blocks: list[str] = []
    for der in unique_ders:
        b64_text = base64.b64encode(der).decode("ascii")
        wrapped = "\n".join(b64_text[i : i + 64] for i in range(0, len(b64_text), 64))
        blk = f"-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----\n"
        try:
            ctx.load_verify_locations(cadata=blk)
        except ssl.SSLError as exc:
            raise ValueError(f"Refusing to stage CA bundle rejected by OpenSSL X.509 parser {path_label}") from exc
        canonical_blocks.append(blk)

    stats = ctx.cert_store_stats()
    if stats.get("x509") != len(unique_ders) or stats.get("x509_ca") != len(unique_ders) or stats.get("crl") != 0:
        raise ValueError(f"Refusing to stage PEM bundle containing non-CA or unaccepted certificates {path_label}")

    out_bytes = "".join(canonical_blocks).encode("ascii")
    if len(out_bytes) > MAX_CA_BUNDLE_BYTES:
        raise ValueError(f"Refusing to stage oversized CA bundle {path_label} (exceeds {MAX_CA_BUNDLE_BYTES} bytes)")
    return out_bytes


def _read_bounded_ca_pem_fd(fd: int, path_label: str, budget: dict[str, Any]) -> bytes:
    """Single-read bounded fetch from an already-opened O_NOFOLLOW fd (eliminates validation/copy TOCTOU)."""
    chunks: list[bytes] = []
    total = 0
    limit = MAX_CA_BUNDLE_BYTES + 1
    while total < limit:
        _check_stage_deadline(budget)
        chunk = os.read(fd, min(65_536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > MAX_CA_BUNDLE_BYTES:
        raise ValueError(f"Refusing to stage oversized CA bundle {path_label} (exceeds {MAX_CA_BUNDLE_BYTES} bytes)")
    return _validate_and_canonicalize_public_ca_pem(b"".join(chunks), path_label)


def _check_stage_entry_allowed(
    entry: str,
    st: os.stat_result,
    label: str,
    fd: int,
    budget: dict[str, Any],
    *,
    parent_name: str,
) -> bytes | None:
    low = entry.lower()
    if stat.S_ISDIR(st.st_mode):
        if low in FORBIDDEN_STAGE_DIRS:
            raise ValueError(f"Refusing to stage forbidden directory {label}/{entry}")
        return None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing to stage special file {label}/{entry}")
    if st.st_nlink > 1:
        raise ValueError(f"Refusing to stage hard-linked file {label}/{entry} (nlink={st.st_nlink})")
    if low == ".env" or (low.startswith(".env.") and low != ".env.example"):
        raise ValueError(f"Refusing to stage dotenv credential file {label}/{entry}")
    if entry == "cacert.pem" and parent_name == "certifi":
        if st.st_size > MAX_CA_BUNDLE_BYTES:
            raise ValueError(f"Refusing to stage oversized CA bundle {label}/{entry} (exceeds {MAX_CA_BUNDLE_BYTES} bytes)")
        return _read_bounded_ca_pem_fd(fd, f"{label}/{entry}", budget)
    if _is_sensitive_stage_basename(entry):
        raise ValueError(f"Refusing to stage sensitive credential file {label}/{entry}")
    if st.st_size > MAX_STAGE_FILE_BYTES:
        raise ValueError(f"Staged file {label}/{entry} exceeds {MAX_STAGE_FILE_BYTES} bytes limit")
    return None


def _write_validated_bytes_to_file(data: bytes, dst_dir_fd: int, dst_name: str, budget: dict[str, Any]) -> None:
    _check_stage_deadline(budget)
    budget["bytes"] += len(data)
    if budget["bytes"] > MAX_STAGE_TOTAL_BYTES:
        raise ValueError(f"Aggregate staged bytes exceed {MAX_STAGE_TOTAL_BYTES} bytes limit")
    dst_fd = os.open(dst_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dst_dir_fd)
    try:
        write_all_fd(dst_fd, data)
        _check_stage_deadline(budget)
    finally:
        os.close(dst_fd)


def _check_stage_deadline(budget: dict[str, Any]) -> None:
    if time.monotonic() > budget["deadline"]:
        raise ValueError(f"Staging exceeded {MAX_STAGE_SECONDS:.0f}s time budget.")


def _hash_fd_bounded(src_fd: int, dst_name: str, budget: dict[str, Any]) -> str:
    """Compute SHA-256 of an already-opened descriptor-pinned file while charging staging byte/time budgets."""
    h = hashlib.sha256()
    file_bytes = 0
    while True:
        _check_stage_deadline(budget)
        chunk = os.read(src_fd, 65_536)
        if not chunk:
            break
        file_bytes += len(chunk)
        budget["bytes"] += len(chunk)
        if file_bytes > MAX_STAGE_FILE_BYTES:
            raise ValueError(f"Staged file {dst_name!r} grew beyond {MAX_STAGE_FILE_BYTES} bytes during read")
        if budget["bytes"] > MAX_STAGE_TOTAL_BYTES:
            raise ValueError(f"Aggregate staged bytes exceed {MAX_STAGE_TOTAL_BYTES} bytes limit")
        h.update(chunk)
    _check_stage_deadline(budget)
    return h.hexdigest()


def _copy_fd_to_file(src_fd: int, dst_dir_fd: int, dst_name: str, mode: int, budget: dict[str, Any]) -> str:
    dst_fd = os.open(
        dst_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o700 if (mode & 0o111) else 0o600,
        dir_fd=dst_dir_fd,
    )
    h = hashlib.sha256()
    try:
        file_bytes = 0
        while True:
            _check_stage_deadline(budget)
            chunk = os.read(src_fd, 65_536)
            if not chunk:
                break
            file_bytes += len(chunk)
            budget["bytes"] += len(chunk)
            if file_bytes > MAX_STAGE_FILE_BYTES:
                raise ValueError(f"Staged file {dst_name!r} grew beyond {MAX_STAGE_FILE_BYTES} bytes during copy")
            if budget["bytes"] > MAX_STAGE_TOTAL_BYTES:
                raise ValueError(f"Aggregate staged bytes exceed {MAX_STAGE_TOTAL_BYTES} bytes limit")
            h.update(chunk)
            write_all_fd(dst_fd, chunk)
        _check_stage_deadline(budget)
    finally:
        os.close(dst_fd)
    return h.hexdigest()


def _record_stage_dir(dest_path: str, budget: dict[str, Any], seen_files: set[str], seen_dirs: dict[str, str]) -> None:
    _check_stage_deadline(budget)
    if not dest_path:
        return
    raw_parts = dest_path.split("/")
    low_parts = dest_path.lower().split("/")
    if len(low_parts) > MAX_STAGE_DEPTH:
        raise ValueError(f"Staged directory depth exceeds maximum ({MAX_STAGE_DEPTH}): workspace/{dest_path}")
    for i in range(1, len(low_parts) + 1):
        anc_low = "/".join(low_parts[:i])
        anc_raw = "/".join(raw_parts[:i])
        if anc_low in seen_files:
            raise ValueError(f"Staged directory collides with staged file: workspace/{anc_raw}")
        if anc_low in seen_dirs:
            if seen_dirs[anc_low] != anc_raw:
                raise ValueError(f"Conflicting directory case spelling in staging: {seen_dirs[anc_low]!r} vs {anc_raw!r}")
        else:
            budget["dirs"] += 1
            if budget["dirs"] > MAX_STAGE_DIRS:
                raise ValueError(f"Staged directory count exceeds maximum ({MAX_STAGE_DIRS})")
            seen_dirs[anc_low] = anc_raw


def _record_stage_file(dest_path: str, budget: dict[str, Any], seen_files: set[str], seen_dirs: dict[str, str]) -> None:
    _check_stage_deadline(budget)
    dest_low = dest_path.lower()
    if dest_low in seen_files or dest_low in seen_dirs:
        raise ValueError(f"Staged file destination collision: workspace/{dest_path}")
    raw_parts = dest_path.split("/")
    if len(raw_parts) - 1 > MAX_STAGE_DEPTH:
        raise ValueError(f"Staged destination depth exceeds maximum ({MAX_STAGE_DEPTH}): workspace/{dest_path}")
    if len(raw_parts) > 1:
        _record_stage_dir("/".join(raw_parts[:-1]), budget, seen_files, seen_dirs)
    seen_files.add(dest_low)
    budget["files"] += 1
    if budget["files"] > MAX_STAGE_FILES:
        raise ValueError(f"Staged file count exceeds maximum ({MAX_STAGE_FILES})")


def _iter_dir_fd_names(dir_fd: int, budget: dict[str, Any]) -> list[str]:
    """Enumerate directory entries from a pinned FD while charging the staging deadline."""
    names: list[str] = []
    with os.scandir(dir_fd) as it:
        for ent in it:
            _check_stage_deadline(budget)
            names.append(ent.name)
            if len(names) > MAX_STAGE_FILES + MAX_STAGE_DIRS:
                raise ValueError("Staged directory entry count exceeds staging budget.")
    names.sort()
    return names


def _walk_stage_dir_fd(
    src_dir_fd: int,
    dst_dir_fd: int | None,
    at_ws_root: bool,
    src_label: str,
    budget: dict[str, Any],
    seen_files: set[str],
    seen_dirs: dict[str, str],
    rel_prefix: str = "",
    depth: int = 0,
) -> None:
    """Single pinned-FD directory walker for BOTH dry-run validation (`dst_dir_fd=None`) and live staging."""
    if depth > MAX_STAGE_DEPTH:
        raise ValueError(f"Staged directory depth exceeds maximum ({MAX_STAGE_DEPTH}): {src_label}")
    for entry in _iter_dir_fd_names(src_dir_fd, budget):
        if at_ws_root and entry.lower() == "behavioral_brief.json":
            raise ValueError(f"Refusing to overwrite behavioral_brief.json via --stage ({src_label}/{entry}).")
        try:
            child_fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=src_dir_fd)
        except OSError as exc:
            raise ValueError(f"Refusing to stage symlink or unreadable entry {src_label}/{entry}: {exc}") from exc
        try:
            st = os.fstat(child_fd)
            validated_bytes = _check_stage_entry_allowed(
                entry, st, src_label, child_fd, budget, parent_name=Path(src_label).name
            )
            dest_path = f"{rel_prefix}/{entry}".lstrip("/")
            if stat.S_ISDIR(st.st_mode):
                _record_stage_dir(dest_path, budget, seen_files, seen_dirs)
                if dst_dir_fd is None:
                    _walk_stage_dir_fd(
                        child_fd, None, False, f"{src_label}/{entry}", budget, seen_files, seen_dirs,
                        rel_prefix=dest_path, depth=depth + 1,
                    )
                else:
                    try:
                        os.mkdir(entry, 0o700, dir_fd=dst_dir_fd)
                    except FileExistsError:
                        pass
                    child_dst_fd = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dst_dir_fd)
                    try:
                        _walk_stage_dir_fd(
                            child_fd, child_dst_fd, False, f"{src_label}/{entry}", budget, seen_files, seen_dirs,
                            rel_prefix=dest_path, depth=depth + 1,
                        )
                    finally:
                        os.close(child_dst_fd)
            else:
                _record_stage_file(dest_path, budget, seen_files, seen_dirs)
                if dst_dir_fd is None:
                    if validated_bytes is not None:
                        budget["bytes"] += len(validated_bytes)
                        if budget["bytes"] > MAX_STAGE_TOTAL_BYTES:
                            raise ValueError(f"Aggregate staged bytes exceed {MAX_STAGE_TOTAL_BYTES} bytes limit")
                        digest = hashlib.sha256(validated_bytes).hexdigest()
                    else:
                        digest = _hash_fd_bounded(child_fd, entry, budget)
                elif validated_bytes is not None:
                    _write_validated_bytes_to_file(validated_bytes, dst_dir_fd, entry, budget)
                    digest = hashlib.sha256(validated_bytes).hexdigest()
                else:
                    digest = _copy_fd_to_file(child_fd, dst_dir_fd, entry, st.st_mode, budget)
                if "digests" in budget:
                    budget["digests"][dest_path] = digest
        finally:
            os.close(child_fd)


def _ensure_rel_dir_fd(root_fd: int, rel_dir: Path) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for part in rel_dir.parts:
            if not part or part in (".", "..") or "/" in part or "\\" in part or part.lower() in FORBIDDEN_STAGE_DIRS:
                raise ValueError(f"Refusing invalid destination directory component: {part!r}")
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _validate_and_optionally_stage(
    stage_specs: list[str],
    ws: Path | None,
    *,
    out_digests: dict[str, str] | None = None,
) -> list[str]:
    """Single shared validation + descriptor-pinned copy path for BOTH --dry-run-grants and execution."""
    summary: list[str] = []
    budget: dict[str, Any] = {
        "files": 0,
        "dirs": 0,
        "bytes": 0,
        "deadline": time.monotonic() + MAX_STAGE_SECONDS,
        "digests": out_digests if out_digests is not None else {},
    }
    seen_files: set[str] = {"behavioral_brief.json"}
    seen_dirs: dict[str, str] = {}
    ws_fd = os.open(str(ws.resolve()), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW) if ws is not None else None
    try:
        for raw in stage_specs:
            _check_stage_deadline(budget)
            src, dest_rel = parse_stage_spec(raw)
            src_fd, st = _open_nofollow_path(src)
            try:
                src_parent = Path(os.path.abspath(str(src))).parent
                validated_bytes = _check_stage_entry_allowed(
                    src.name, st, str(src_parent), src_fd, budget, parent_name=src_parent.name
                )
                rel_dest = _validate_stage_dest(src, st, dest_rel)
                if not stat.S_ISDIR(st.st_mode) and _is_sensitive_stage_basename(rel_dest.name):
                    if not (validated_bytes is not None and rel_dest.name == "cacert.pem"):
                        raise ValueError(f"Refusing to stage file to sensitive destination filename workspace/{rel_dest}")
                prefix = "/".join(rel_dest.parts) if rel_dest.parts else ""
                if stat.S_ISDIR(st.st_mode):
                    src_abs = os.path.abspath(str(src))
                    if prefix:
                        _record_stage_dir(prefix, budget, seen_files, seen_dirs)
                    if ws_fd is None:
                        _walk_stage_dir_fd(src_fd, None, not rel_dest.parts, src_abs, budget, seen_files, seen_dirs, rel_prefix=prefix)
                    else:
                        target_dir_fd = _ensure_rel_dir_fd(ws_fd, rel_dest)
                        try:
                            _walk_stage_dir_fd(src_fd, target_dir_fd, not rel_dest.parts, src_abs, budget, seen_files, seen_dirs, rel_prefix=prefix)
                        finally:
                            os.close(target_dir_fd)
                    label = f"workspace/{rel_dest}/" if rel_dest.parts else "workspace/"
                    summary.append(f"{src_abs} -> {label}")
                else:
                    dest_path = "/".join(rel_dest.parts)
                    _record_stage_file(dest_path, budget, seen_files, seen_dirs)
                    if ws_fd is None:
                        if validated_bytes is not None:
                            budget["bytes"] += len(validated_bytes)
                            if budget["bytes"] > MAX_STAGE_TOTAL_BYTES:
                                raise ValueError(f"Aggregate staged bytes exceed {MAX_STAGE_TOTAL_BYTES} bytes limit")
                            digest = hashlib.sha256(validated_bytes).hexdigest()
                        else:
                            digest = _hash_fd_bounded(src_fd, rel_dest.name, budget)
                    else:
                        parent_fd = _ensure_rel_dir_fd(ws_fd, rel_dest.parent)
                        try:
                            if validated_bytes is not None:
                                _write_validated_bytes_to_file(validated_bytes, parent_fd, rel_dest.name, budget)
                                digest = hashlib.sha256(validated_bytes).hexdigest()
                            else:
                                digest = _copy_fd_to_file(src_fd, parent_fd, rel_dest.name, st.st_mode, budget)
                        finally:
                            os.close(parent_fd)
                    budget["digests"][dest_path] = digest
                    summary.append(f"{os.path.abspath(str(src))} -> workspace/{rel_dest}")
            finally:
                os.close(src_fd)
        _check_stage_deadline(budget)
    finally:
        if ws_fd is not None:
            os.close(ws_fd)
    return summary


def _ancestor_dirs(p: Path) -> list[Path]:
    resolved = p.resolve()
    ancestors = list(reversed(resolved.parents))
    return [a for a in ancestors if str(a) != "/"]


_MACOS_RUNTIME_READ_ROOTS = (
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library/Frameworks",
    "/Library/Developer",
    "/Library/Apple",
    "/Applications/Xcode.app",
    "/opt/homebrew",
    "/usr/local",
    "/private/etc/localtime",
    "/private/etc/hosts",
    "/private/etc/ssl",
    "/private/etc/protocols",
    "/private/etc/services",
    "/private/etc/paths",
    "/private/etc/paths.d",
    "/private/var/db/timezone",
    "/private/var/db/dyld",
    "/private/var/select",
)

_MACOS_SAFE_DEV_READ_LITERALS = (
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
)

_MACOS_TRAVERSAL_META_LITERALS = (
    "/",
    "/private",
    "/private/etc",
    "/private/var",
    "/private/var/db",
    "/etc",
    "/var",
    "/tmp",
    "/private/tmp",
    "/dev",
    "/Library",
    "/Library/Preferences",
    "/Applications",
    "/opt",
    "/opt/homebrew/etc",
    "/Users",
)


def generate_seatbelt_profile(
    workspace: Path,
    scratch: Path,
    home_roots: list[Path],
    allow_localhost: bool = False,
) -> str:
    ws_resolved = workspace.resolve()
    sc_resolved = scratch.resolve()
    ws_esc = escape_seatbelt_str(str(ws_resolved))
    sc_esc = escape_seatbelt_str(str(sc_resolved))
    lines = [
        "(version 1)",
        ";;; Strict default-deny sandbox: denies clipboard Mach IPC (com.apple.pasteboard), external signals, /dev/ttys*, and all ungranted ops",
        "(deny default)",
        ";;; Allow execution & forking strictly inside the inherited sandbox",
        "(allow process-exec)",
        "(allow process-fork)",
        ";;; Allow signaling ONLY self and processes in the same sandbox (external host PIDs denied with EPERM)",
        "(allow signal (target self))",
        "(allow signal (target same-sandbox))",
        ";;; Read-only sysctl required by macOS dyld and language runtimes (sysctl-write remains denied)",
        "(allow sysctl-read)",
        ";;; macOS dyld/libSystem opens '/' itself during process startup (literal '/' only, never subpath '/')",
        '(allow file-read* (literal "/"))',
        ";;; Allow metadata-only traversal on exact root/symlink components (never directory listing)",
    ]
    seen_meta: set[str] = set()
    for lit in (*_MACOS_TRAVERSAL_META_LITERALS, *(str(a) for a in _ancestor_dirs(ws_resolved)), *(str(a) for a in _ancestor_dirs(sc_resolved))):
        if lit not in seen_meta:
            seen_meta.add(lit)
            lines.append(f'(allow file-read-metadata (literal "{escape_seatbelt_str(lit)}"))')
    lines.append(";;; Allow read-only access ONLY to required macOS system and toolchain runtime paths")
    for rt in _MACOS_RUNTIME_READ_ROOTS:
        lines.append(f'(allow file-read* (subpath "{escape_seatbelt_str(rt)}"))')
    lines.append(";;; Allow Xcode license plist, xcode_select_link, and versioned Xcode bundles so /usr/bin/python3, git, cc, and make work")
    lines.append('(allow file-read* (literal "/Library/Preferences/com.apple.dt.Xcode.plist"))')
    lines.append('(allow file-read* (literal "/private/var/db/xcode_select_link"))')
    lines.append('(allow file-read* (regex #"^/Applications/Xcode[^/]*\\.app(/.*)?$"))')
    lines.append(";;; Allow read-only access ONLY to safe pseudo-devices (NEVER /dev/tty or /dev/ttys*)")
    for dev_lit in _MACOS_SAFE_DEV_READ_LITERALS:
        lines.append(f'(allow file-read* (literal "{dev_lit}"))')
    lines.append('(allow file-read* (subpath "/dev/fd"))')
    lines.append(";;; Deny Homebrew/local state & config trees (service configs, DBs) and protected home roots")
    for denied_sub in ("/opt/homebrew/etc", "/opt/homebrew/var", "/usr/local/etc", "/usr/local/var"):
        lines.append(f'(deny file-read* (subpath "{denied_sub}"))')
    lines.append(";;; Re-allow read-only Homebrew OpenSSL config only (required by Homebrew node; rest of /opt/homebrew/etc stays denied)")
    lines.append('(allow file-read* (regex #"^/opt/homebrew/etc/openssl@[0-9]+(\\.[0-9]+)*(/.*)?$"))')
    for hr in home_roots:
        hr_esc = escape_seatbelt_str(str(hr))
        lines.append(f'(deny file-read* (subpath "{hr_esc}"))')
    lines.extend([
        ";;; Re-allow reading ONLY the freshly allocated standalone workspace and private scratch dir",
        f'(allow file-read* (subpath "{ws_esc}"))',
        f'(allow file-read* (subpath "{sc_esc}"))',
        ";;; Allow writes ONLY to workspace, private scratch, /dev/null, and /dev/zero (NEVER /dev/tty)",
        f'(allow file-write* (subpath "{ws_esc}"))',
        f'(allow file-write* (subpath "{sc_esc}"))',
        '(allow file-write* (literal "/dev/null"))',
        '(allow file-write* (literal "/dev/zero"))',
    ])
    if allow_localhost:
        lines.extend([
            ";;; Explicitly allow localhost loopback bind, inbound, and outbound only",
            '(allow network-bind (local ip "localhost:*"))',
            '(allow network-inbound (local ip "localhost:*"))',
            '(allow network-outbound (remote ip "localhost:*"))',
        ])
    return "\n".join(lines) + "\n"


# Linux seccomp-BPF constants (verified against <linux/audit.h>, <linux/filter.h>, <linux/seccomp.h>)
_BPF_LD_W_ABS = 0x20
_BPF_ALU_AND_K = 0x54
_BPF_JMP_JEQ_K = 0x15
_BPF_JMP_JGE_K = 0x35
_BPF_RET_K = 0x06

_X32_SYSCALL_BIT = 0x40000000
_SECCOMP_RET_KILL_THREAD = 0x00000000
_SECCOMP_RET_ERRNO_EPERM = 0x00050000 | 1  # EPERM == 1 on Linux x86_64 & aarch64
_SECCOMP_RET_ALLOW = 0x7FFF0000

_AF_UNIX = 1
_AF_INET = 2
_AF_INET6 = 10
_SOCK_STREAM = 1
_SOCK_DGRAM = 2
# On Linux x86_64 and aarch64: SOCK_NONBLOCK == 0o4000 (0x800), SOCK_CLOEXEC == 0o2000000 (0x80000)
_SOCK_TYPE_MASK = 0xFFFFFFFF ^ (0o4000 | 0o2000000)

_X86_64_SECCOMP = {"audit_arch": 0xC000003E, "sys_socket": 41, "sys_socketpair": 53, "sys_io_uring_setup": 425}
_AARCH64_SECCOMP = {"audit_arch": 0xC00000B7, "sys_socket": 198, "sys_socketpair": 199, "sys_io_uring_setup": 425}
_LINUX_SECCOMP_ARCH: dict[str, dict[str, int]] = {
    "x86_64": _X86_64_SECCOMP,
    "amd64": _X86_64_SECCOMP,
    "aarch64": _AARCH64_SECCOMP,
    "arm64": _AARCH64_SECCOMP,
}


def _bpf_stmt(code: int, k: int) -> bytes:
    return struct.pack("<HBBI", code, 0, 0, k)


def _bpf_jump(code: int, k: int, jt: int, jf: int) -> bytes:
    return struct.pack("<HBBI", code, jt, jf, k)


def build_linux_seccomp_bpf(machine: str | None = None, *, allow_isolated_loopback: bool = False) -> bytes:
    """Build native-ABI Linux seccomp-BPF program denying io_uring and controlling socket creation.

    - Kills foreign/compat syscall ABIs (SECCOMP_RET_KILL_THREAD).
    - Always denies io_uring_setup with EPERM.
    - Offline mode: denies socket and socketpair with EPERM (true zero-socket offline).
    - Isolated loopback mode (inside --unshare-net): permits socket/socketpair ONLY for
      AF_UNIX, AF_INET, AF_INET6 (host network & host loopback remain unreachable).
    """
    arch_key = (machine or platform.machine()).lower()
    spec = _LINUX_SECCOMP_ARCH.get(arch_key)
    if spec is None:
        raise ValueError(f"Unsupported Linux architecture for seccomp filter: {arch_key!r}")

    arch = spec["audit_arch"]
    s_sock = spec["sys_socket"]
    s_pair = spec["sys_socketpair"]
    s_uring = spec["sys_io_uring_setup"]

    if not allow_isolated_loopback:
        insns = [
            _bpf_stmt(_BPF_LD_W_ABS, 4),                            # 0: A = arch
            _bpf_jump(_BPF_JMP_JEQ_K, arch, 0, 7),                  # 1: arch == native -> 2 else 9 (KILL)
            _bpf_stmt(_BPF_LD_W_ABS, 0),                            # 2: A = nr
            _bpf_jump(_BPF_JMP_JGE_K, _X32_SYSCALL_BIT, 5, 0),      # 3: nr >= __X32_SYSCALL_BIT -> 9 (KILL) else 4
            _bpf_jump(_BPF_JMP_JEQ_K, s_uring, 3, 0),               # 4: io_uring_setup -> 8 (EPERM) else 5
            _bpf_jump(_BPF_JMP_JEQ_K, s_sock, 2, 0),                # 5: socket -> 8 (EPERM) else 6
            _bpf_jump(_BPF_JMP_JEQ_K, s_pair, 1, 0),                # 6: socketpair -> 8 (EPERM) else 7
            _bpf_stmt(_BPF_RET_K, _SECCOMP_RET_ALLOW),              # 7: ALLOW
            _bpf_stmt(_BPF_RET_K, _SECCOMP_RET_ERRNO_EPERM),        # 8: EPERM
            _bpf_stmt(_BPF_RET_K, _SECCOMP_RET_KILL_THREAD),        # 9: KILL foreign/x32 ABI
        ]
    else:
        insns = [
            _bpf_stmt(_BPF_LD_W_ABS, 4),                            # 0: A = arch
            _bpf_jump(_BPF_JMP_JEQ_K, arch, 0, 19),                 # 1: arch == native -> 2 else 21 (KILL)
            _bpf_stmt(_BPF_LD_W_ABS, 0),                            # 2: A = nr
            _bpf_jump(_BPF_JMP_JGE_K, _X32_SYSCALL_BIT, 17, 0),     # 3: nr >= __X32_SYSCALL_BIT -> 21 (KILL) else 4
            _bpf_jump(_BPF_JMP_JEQ_K, s_uring, 15, 0),              # 4: io_uring_setup -> 20 (EPERM) else 5
            _bpf_jump(_BPF_JMP_JEQ_K, s_sock, 1, 0),                # 5: socket -> 7 else 6
            _bpf_jump(_BPF_JMP_JEQ_K, s_pair, 0, 12),               # 6: socketpair -> 7 else 19 (ALLOW)
            _bpf_stmt(_BPF_LD_W_ABS, 20),                           # 7: A = high32(args[0])
            _bpf_jump(_BPF_JMP_JEQ_K, 0, 0, 11),                    # 8: ==0 -> 9 else 20 (EPERM)
            _bpf_stmt(_BPF_LD_W_ABS, 16),                           # 9: A = low32(args[0]) (domain)
            _bpf_jump(_BPF_JMP_JEQ_K, _AF_UNIX, 2, 0),              # 10: AF_UNIX -> 13 else 11
            _bpf_jump(_BPF_JMP_JEQ_K, _AF_INET, 1, 0),              # 11: AF_INET -> 13 else 12
            _bpf_jump(_BPF_JMP_JEQ_K, _AF_INET6, 0, 7),             # 12: AF_INET6 -> 13 else 20 (EPERM)
            _bpf_stmt(_BPF_LD_W_ABS, 28),                           # 13: A = high32(args[1]) (type high)
            _bpf_jump(_BPF_JMP_JEQ_K, 0, 0, 5),                     # 14: ==0 -> 15 else 20 (EPERM)
            _bpf_stmt(_BPF_LD_W_ABS, 24),                           # 15: A = low32(args[1]) (type)
            _bpf_stmt(_BPF_ALU_AND_K, _SOCK_TYPE_MASK),             # 16: strip SOCK_NONBLOCK|SOCK_CLOEXEC
            _bpf_jump(_BPF_JMP_JEQ_K, _SOCK_STREAM, 1, 0),          # 17: SOCK_STREAM -> 19 (ALLOW) else 18
            _bpf_jump(_BPF_JMP_JEQ_K, _SOCK_DGRAM, 0, 1),           # 18: SOCK_DGRAM -> 19 (ALLOW) else 20 (EPERM)
            _bpf_stmt(_BPF_RET_K, _SECCOMP_RET_ALLOW),              # 19: ALLOW
            _bpf_stmt(_BPF_RET_K, _SECCOMP_RET_ERRNO_EPERM),        # 20: EPERM
            _bpf_stmt(_BPF_RET_K, _SECCOMP_RET_KILL_THREAD),        # 21: KILL foreign/x32 ABI
        ]
    return b"".join(insns)


def _find_trusted_bwrap() -> str | None:
    """Locate bubblewrap ONLY in fixed trusted system directories (never user-writable PATH)."""
    for cand in ("/usr/bin/bwrap", "/bin/bwrap"):
        p = Path(cand)
        if p.exists() and not p.is_symlink():
            st = p.stat()
            if stat.S_ISREG(st.st_mode) and (st.st_mode & 0o111):
                return cand
    return None


def _path_overlaps_any(target: Path, roots: list[Path]) -> bool:
    try:
        resolved = target.resolve()
    except OSError:
        return True
    for r in roots:
        if resolved == r or r in resolved.parents or resolved in r.parents:
            return True
    return False


def build_linux_bwrap_argv(
    bwrap_bin: str,
    workspace: Path,
    scratch: Path,
    command: list[str],
    *,
    seccomp_fd: int,
    home_roots: list[Path],
    runtime_probe_root: Path = Path("/"),
) -> list[str]:
    """Construct fail-closed Linux bubblewrap argv with isolated namespaces, RO system runtimes, and seccomp."""
    argv: list[str] = [
        bwrap_bin,
        "--unshare-user", "--disable-userns",
        "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
        "--hostname", "ghostspec",
        "--die-with-parent", "--new-session",
        "--cap-drop", "ALL",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/scratch",
        "--setenv", "TMPDIR", "/scratch",
        "--setenv", "LANG", "C.UTF-8",
    ]

    # Bind only verified read-only system runtime trees (never overlapping protected homes)
    for rel in ("usr/bin", "usr/lib", "usr/lib64"):
        host_p = runtime_probe_root / rel
        if host_p.exists():
            if host_p.is_symlink() or not host_p.is_dir():
                if rel in ("usr/bin", "usr/lib"):
                    raise RuntimeError(f"Unsupported Linux runtime root layout at /{rel}")
                continue
            if _path_overlaps_any(host_p, home_roots):
                raise RuntimeError(f"Refusing runtime mount /{rel}: overlaps protected home directory.")
            argv.extend(["--ro-bind", f"/{rel}", f"/{rel}"])
        elif rel in ("usr/bin", "usr/lib"):
            raise RuntimeError(f"Required Linux runtime directory missing: /{rel}")

    for name in ("bin", "lib", "lib64"):
        host_p = runtime_probe_root / name
        if host_p.is_symlink():
            link_target = os.readlink(host_p)
            norm = link_target.lstrip("/")
            if norm not in {f"usr/{name}"}:
                raise RuntimeError(f"Unexpected top-level symlink /{name} -> {link_target!r}")
            argv.extend(["--symlink", norm, f"/{name}"])
        elif host_p.is_dir():
            if _path_overlaps_any(host_p, home_roots):
                raise RuntimeError(f"Refusing runtime mount /{name}: overlaps protected home directory.")
            argv.extend(["--ro-bind", f"/{name}", f"/{name}"])

    ld_cache = runtime_probe_root / "etc/ld.so.cache"
    if ld_cache.exists() and not ld_cache.is_symlink() and ld_cache.is_file():
        argv.extend(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"])

    argv.extend([
        "--dir", "/home",
        "--dir", "/root",
        "--dir", "/tmp",
        "--dir", "/dev",
        "--dev-bind", "/dev/null", "/dev/null",
        "--dev-bind", "/dev/urandom", "/dev/urandom",
        "--bind", str(workspace.resolve()), "/workspace",
        "--bind", str(scratch.resolve()), "/scratch",
        "--remount-ro", "/",
        "--chdir", "/workspace",
        "--seccomp", str(seccomp_fd),
        "--",
        *command,
    ])
    return argv


_DARWIN_P_PID = 1
_DARWIN_WNOHANG = 0x00000001
_DARWIN_WEXITED = 0x00000004
_DARWIN_WNOWAIT = 0x00000020
_MAX_PENDING_STREAM_BYTES = 256 * 1024
_PIPE_WRITE_CHUNK = 4096


def _peek_child_state_nowait(pid: int) -> str:
    """Peek child exit status WITHOUT reaping (keeps PID/PGID pinned against kernel reuse).

    Returns:
      - 'running': child is still alive
      - 'exited':  child has exited and remains an un-reaped zombie owned by this process
      - 'lost':    ECHILD — this process no longer owns wait status (never killpg!)
    Works on Python >=3.11 across macOS (using libc waitid on 3.11/3.12 where os.waitid is absent) and Linux.
    """
    if hasattr(os, "waitid"):
        try:
            res = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            return "exited" if res is not None else "running"
        except ChildProcessError:
            return "lost"
    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.waitid
    fn.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_void_p, ctypes.c_int]
    fn.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(256)
    rc = fn(_DARWIN_P_PID, pid, buf, _DARWIN_WEXITED | _DARWIN_WNOHANG | _DARWIN_WNOWAIT)
    if rc != 0:
        err = ctypes.get_errno()
        if err == errno.ECHILD:
            return "lost"
        if err == errno.EINTR:
            return "running"
        raise OSError(err, os.strerror(err))
    si_signo = ctypes.c_int.from_buffer(buf, 0).value
    return "exited" if si_signo != 0 else "running"


class _TerminalEscapeSanitizer:
    """UTF-8-aware streaming byte sanitizer that strips ANSI CSI/OSC (including OSC-52), DCS/PM/APC, and C1 controls.

    Preserves all valid UTF-8 multibyte characters (emojis, smart quotes, Cyrillic, CJK, etc.) byte-for-byte,
    even when split across chunk boundaries, while stripping 7-bit ESC sequences, UTF-8-encoded C1 controls
    (U+0080..U+009F = 0xC2 0x80..0x9F), and invalid standalone raw 0x80..0x9F bytes.
    """

    _NORMAL = 0
    _ESC = 1
    _CSI = 2
    _OSC = 3
    _OSC_ESC = 4
    _OSC_C2 = 5
    _ESC_ONE = 6

    def __init__(self) -> None:
        self._state = self._NORMAL
        self._seq_len = 0
        self._utf8_buf = bytearray()
        self._utf8_rem = 0

    @staticmethod
    def _utf8_lead_len(b: int) -> int:
        if 0xC2 <= b <= 0xDF:
            return 2
        if 0xE0 <= b <= 0xEF:
            return 3
        if 0xF0 <= b <= 0xF4:
            return 4
        return 0

    def _valid_utf8_continuation(self, b: int) -> bool:
        if not (0x80 <= b <= 0xBF):
            return False
        if len(self._utf8_buf) == 1:
            lead = self._utf8_buf[0]
            if lead == 0xE0 and b < 0xA0:
                return False
            if lead == 0xED and b > 0x9F:
                return False
            if lead == 0xF0 and b < 0x90:
                return False
            if lead == 0xF4 and b > 0x8F:
                return False
        return True

    def _handle_normal_byte(self, b: int, out: bytearray) -> None:
        if self._utf8_rem > 0:
            if self._valid_utf8_continuation(b):
                self._utf8_buf.append(b)
                self._utf8_rem -= 1
                if self._utf8_rem == 0:
                    if len(self._utf8_buf) == 2 and self._utf8_buf[0] == 0xC2 and 0x80 <= self._utf8_buf[1] <= 0x9F:
                        c1 = self._utf8_buf[1]
                        self._utf8_buf.clear()
                        if c1 == 0x9B:
                            self._state, self._seq_len = self._CSI, 2
                        elif c1 in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
                            self._state, self._seq_len = self._OSC, 2
                        return
                    out.extend(self._utf8_buf)
                    self._utf8_buf.clear()
                return
            # Malformed UTF-8 sequence: discard incomplete lead bytes and re-process `b` cleanly
            self._utf8_buf.clear()
            self._utf8_rem = 0

        if b == 0x1B:
            self._state, self._seq_len = self._ESC, 1
        elif b < 0x80:
            out.append(b)
        elif 0x80 <= b <= 0x9F:
            # Standalone invalid raw C1 byte (not a continuation of a valid UTF-8 sequence)
            if b == 0x9B:
                self._state, self._seq_len = self._CSI, 1
            elif b in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
                self._state, self._seq_len = self._OSC, 1
        else:
            lead_len = self._utf8_lead_len(b)
            if lead_len > 0:
                self._utf8_buf.append(b)
                self._utf8_rem = lead_len - 1
            # Else invalid raw byte (0xA0..0xC1, 0xF5..0xFF): drop safely

    def feed(self, data: bytes) -> bytes:
        if self._state == self._NORMAL and self._utf8_rem == 0 and data.isascii() and b"\x1b" not in data:
            return data
        out = bytearray()
        for b in data:
            st = self._state
            if st == self._NORMAL:
                self._handle_normal_byte(b, out)
            elif st == self._ESC:
                if b == 0x5B:  # '[' -> CSI
                    self._state, self._seq_len = self._CSI, 2
                elif b in (0x5D, 0x50, 0x5E, 0x5F, 0x58):  # ']', 'P', '^', '_', 'X' -> OSC/DCS/PM/APC/SOS
                    self._state, self._seq_len = self._OSC, 2
                elif b in (0x28, 0x29, 0x2A, 0x2B):  # charset designators
                    self._state, self._seq_len = self._ESC_ONE, 2
                else:
                    self._state, self._seq_len = self._NORMAL, 0
            elif st == self._ESC_ONE:
                self._state, self._seq_len = self._NORMAL, 0
            elif st == self._CSI:
                self._seq_len += 1
                if (0x40 <= b <= 0x7E) or self._seq_len >= 4096:
                    self._state, self._seq_len = self._NORMAL, 0
            elif st == self._OSC:
                self._seq_len += 1
                if b in (0x07, 0x9C) or self._seq_len >= 65536:
                    self._state, self._seq_len = self._NORMAL, 0
                elif b == 0x1B:
                    self._state = self._OSC_ESC
                elif b == 0xC2:
                    self._state = self._OSC_C2
            elif st == self._OSC_ESC:
                self._seq_len += 1
                if b == 0x5C or self._seq_len >= 65536:  # ST = ESC \
                    self._state, self._seq_len = self._NORMAL, 0
                elif b != 0x1B:
                    self._state = self._OSC
            elif st == self._OSC_C2:
                self._seq_len += 1
                if b == 0x9C or self._seq_len >= 65536:  # UTF-8 ST = 0xC2 0x9C
                    self._state, self._seq_len = self._NORMAL, 0
                elif b == 0x1B:
                    self._state = self._OSC_ESC
                elif b != 0xC2:
                    self._state = self._OSC
        return bytes(out)


def _sanitize_terminal_bytes(data: bytes) -> bytes:
    """Strip ANSI CSI/OSC (including OSC-52 clipboard writes), DCS/PM/APC, and ESC control sequences."""
    return _TerminalEscapeSanitizer().feed(data)


def _try_flush_stream_nonblocking(dst: Any, pending: bytearray) -> bool:
    """Write up to PIPE_BUF bytes if downstream is immediately writable (never stalls deadline checks)."""
    if not pending or dst is None:
        pending.clear()
        return True
    dst_fd: int | None = None
    try:
        dst_fd = dst.fileno()
    except (OSError, AttributeError, ValueError):
        dst_fd = None
    if dst_fd is not None:
        try:
            _, w_rdy, _ = select.select([], [dst_fd], [], 0.0)
        except (OSError, ValueError):
            w_rdy = []
        if not w_rdy:
            return False
        chunk = bytes(pending[:_PIPE_WRITE_CHUNK])
        try:
            written = os.write(dst_fd, chunk)
            if written > 0:
                del pending[:written]
            return True
        except OSError:
            pending.clear()
            return False
    # Non-FD Python stream (e.g. io.StringIO in tests)
    chunk = bytes(pending[:_PIPE_WRITE_CHUNK])
    del pending[: len(chunk)]
    try:
        if hasattr(dst, "buffer"):
            dst.buffer.write(chunk)
            dst.buffer.flush()
        else:
            dst.write(chunk.decode("utf-8", errors="replace"))
            dst.flush()
    except OSError:
        pending.clear()
    return True


def _run_supervised_process(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    timeout: float,
    pass_fds: tuple[int, ...] = (),
    out_pid: list[int] | None = None,
) -> int:
    """Run process in a dedicated session with single-owner nonblocking selector pipes (zero forwarding threads).

    Allocates selector BEFORE Popen, preserves leader PID via WNOWAIT until AFTER the single final
    killpg(SIGKILL), never issues killpg if wait ownership is lost (ECHILD) or already reaped,
    and avoids blocking on stalled downstream stdout/stderr consumers so timeouts always fire on time.
    """
    sel = selectors.DefaultSelector()
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            pass_fds=pass_fds,
            start_new_session=True,
        )
        if out_pid is not None:
            out_pid.append(proc.pid)
    except BaseException:
        sel.close()
        raise

    reaped = False
    wait_owned = True
    sigkill_sent = False
    streams: dict[int, tuple[Any, bytearray, bool, _TerminalEscapeSanitizer]] = {}  # fd -> (dst_stream, pending_buf, eof, sanitizer)

    def _sync_read_registrations() -> None:
        for fd, (_dst, pending, eof, _san) in streams.items():
            registered = fd in sel.get_map()
            want = (not eof) and (len(pending) < _MAX_PENDING_STREAM_BYTES)
            if want and not registered:
                sel.register(fd, selectors.EVENT_READ)
            elif (not want) and registered:
                sel.unregister(fd)

    def _flush_pending_all() -> None:
        for _fd, (dst, pending, _eof, _san) in streams.items():
            if pending:
                _try_flush_stream_nonblocking(dst, pending)

    def _step_io(wait_s: float) -> None:
        _flush_pending_all()
        _sync_read_registrations()
        if not sel.get_map():
            if wait_s > 0.0:
                time.sleep(wait_s)
            _flush_pending_all()
            return
        for key, _events in sel.select(timeout=max(0.0, wait_s)):
            fd = key.fd
            dst, pending, _eof, san = streams[fd]
            room = max(0, _MAX_PENDING_STREAM_BYTES - len(pending))
            if room == 0:
                continue
            try:
                chunk = os.read(fd, min(8192, room))
            except BlockingIOError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                streams[fd] = (dst, pending, True, san)
                try:
                    sel.unregister(fd)
                except Exception:
                    pass
                continue
            clean_chunk = san.feed(chunk)
            if clean_chunk:
                pending.extend(clean_chunk)
                _try_flush_stream_nonblocking(dst, pending)

    def _drain_bounded(max_s: float = 0.2) -> None:
        end = time.monotonic() + max_s
        while True:
            has_open = any(not eof for _d, _p, eof, _s in streams.values())
            has_pending = any(bool(p) for _d, p, _eof, _s in streams.values())
            if not has_open and not has_pending:
                break
            rem = end - time.monotonic()
            if rem <= 0.0:
                break
            _step_io(min(0.04, rem))

    def _safe_killpg(sig: int) -> None:
        # Never signal unless this process still owns wait status on proc.pid!
        if reaped or not wait_owned or proc.returncode is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass

    def _killpg_and_reap(*, graceful: bool) -> int | None:
        nonlocal reaped, wait_owned, sigkill_sent
        rc_out: int | None = proc.returncode
        if graceful and not reaped and wait_owned and not sigkill_sent:
            try:
                _safe_killpg(signal.SIGTERM)
                grace_end = time.monotonic() + 1.0
                while time.monotonic() < grace_end:
                    _step_io(min(0.05, max(0.0, grace_end - time.monotonic())))
                    st = _peek_child_state_nowait(proc.pid)
                    if st == "lost":
                        wait_owned = False
                        reaped = True
                        return rc_out
                    if st == "exited":
                        break
            except BaseException:
                pass
        # Issue SIGKILL at most once while PID/PGID ownership is still guaranteed, BEFORE reaping!
        if not reaped and wait_owned and not sigkill_sent:
            _safe_killpg(signal.SIGKILL)
            sigkill_sent = True
        # Reap separately (an interrupted wait NEVER re-issues killpg!)
        while not reaped and wait_owned:
            try:
                rc_out = proc.wait(timeout=5.0)
                reaped = True
            except subprocess.TimeoutExpired:
                break
            except ChildProcessError:
                wait_owned = False
                reaped = True
                break
            except BaseException:
                try:
                    rc_out = proc.wait(timeout=2.0)
                    reaped = True
                except Exception:
                    pass
                raise
        return rc_out

    try:
        for pipe, dst in ((proc.stdout, sys.stdout), (proc.stderr, sys.stderr)):
            if pipe is not None:
                fd = pipe.fileno()
                os.set_blocking(fd, False)
                streams[fd] = (dst, bytearray(), False, _TerminalEscapeSanitizer())
        _sync_read_registrations()

        deadline = time.monotonic() + timeout
        timed_out = False
        while True:
            st = _peek_child_state_nowait(proc.pid)
            if st == "lost":
                wait_owned = False
                reaped = True
                break
            if st == "exited":
                break
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                timed_out = True
                break
            _step_io(min(0.05, rem))

        if timed_out:
            _killpg_and_reap(graceful=True)
            _drain_bounded(0.15)
            print(f"[ghostspec] Error: sandboxed command timed out after {timeout}s.", file=sys.stderr)
            return 124

        rc = _killpg_and_reap(graceful=False)
        _drain_bounded(0.25)
        return 0 if rc is None else rc
    except BaseException:
        _killpg_and_reap(graceful=True)
        raise
    finally:
        try:
            sel.close()
        except Exception:
            pass
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


_SANDBOX_RUN_ID_ENV = "GHOSTSPEC_SANDBOX_RUN_ID"


def _select_macos_sandbox_survivors(
    ps_argv_rows: list[tuple[int, int, int, str]],
    ps_env_rows: dict[int, str],
    *,
    run_id: str,
    exclude_pids: set[int],
    root_pid: int | None = None,
) -> set[int]:
    """Select ONLY UID-owned PIDs with verified sandbox ownership (pgid/ppid tree or exact per-run env token).

    Never matches workspace/scratch path strings in argv or lsof so unrelated host processes cannot be signaled.
    """
    env_marker = f"{_SANDBOX_RUN_ID_ENV}={run_id}"
    children_by_ppid: dict[int, list[int]] = {}
    pgid_by_pid: dict[int, int] = {}
    argv_by_pid: dict[int, str] = {}
    for pid, ppid, pgid, argv_only in ps_argv_rows:
        children_by_ppid.setdefault(ppid, []).append(pid)
        pgid_by_pid[pid] = pgid
        argv_by_pid[pid] = argv_only

    survivors: set[int] = set()
    if root_pid is not None:
        # 1. Verified process-group / descendant-tree ownership
        queue: list[int] = [root_pid]
        seen: set[int] = {root_pid}
        for pid, pgid in pgid_by_pid.items():
            if pgid == root_pid and pid not in seen:
                seen.add(pid)
                queue.append(pid)
        while queue:
            cur = queue.pop()
            if cur not in exclude_pids and cur in argv_by_pid:
                survivors.add(cur)
            for child in children_by_ppid.get(cur, ()):
                if child not in seen:
                    seen.add(child)
                    queue.append(child)

    # 2. Exact unguessable per-run environment token (isolated from argv) for setsid/double-fork orphans
    for pid, argv_only in argv_by_pid.items():
        if pid in exclude_pids or pid in survivors:
            continue
        full = ps_env_rows.get(pid)
        if full is None or not full.startswith(argv_only):
            continue
        env_tail = full[len(argv_only):]
        if env_marker in env_tail.split():
            survivors.add(pid)
    return survivors


def _find_macos_sandbox_survivors(
    run_id: str,
    *,
    exclude_pids: set[int],
    root_pid: int | None = None,
) -> set[int]:
    """Query macOS ps for UID-owned processes with verified sandbox ownership."""
    uid_str = str(os.geteuid())
    argv_rows: list[tuple[int, int, int, str]] = []
    env_rows: dict[int, str] = {}
    try:
        ps_argv = subprocess.run(
            ["/bin/ps", "-xww", "-u", uid_str, "-o", "pid=,ppid=,pgid=,command="],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        for line in ps_argv.stdout.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) == 4 and parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
                argv_rows.append((int(parts[0]), int(parts[1]), int(parts[2]), parts[3]))
        ps_env = subprocess.run(
            ["/bin/ps", "-xEww", "-u", uid_str, "-o", "pid=,command="],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        for line in ps_env.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                env_rows[int(parts[0])] = parts[1]
    except Exception:
        return set()
    return _select_macos_sandbox_survivors(
        argv_rows,
        env_rows,
        run_id=run_id,
        exclude_pids=exclude_pids,
        root_pid=root_pid,
    )


def _warn_unverified_macos_dir_holders(root_dir: Path, *, exclude_pids: set[int]) -> None:
    """Diagnostic-only check: warn without signaling if any unverified process references root_dir."""
    if not Path("/usr/sbin/lsof").exists():
        return
    try:
        ls = subprocess.run(
            ["/usr/sbin/lsof", "-t", "+D", str(root_dir.resolve())],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        holders = sorted({int(s) for ln in ls.stdout.splitlines() if (s := ln.strip()).isdigit() and int(s) not in exclude_pids})
        if holders:
            print(
                f"[ghostspec] Warning: unverified process(es) {holders} still reference sandbox directory {root_dir}; skipping signal.",
                file=sys.stderr,
            )
    except Exception:
        pass


def _reap_macos_sandbox_survivors(root_dir: Path, run_id: str, *, root_pid: int | None = None) -> None:
    """Terminate verified sandbox-owned survivors (including setsid/double-fork orphans) before workspace cleanup."""
    exclude = {os.getpid(), os.getppid()}
    for sig, wait_s in ((signal.SIGTERM, 0.25), (signal.SIGKILL, 0.5)):
        pids = _find_macos_sandbox_survivors(run_id, exclude_pids=exclude, root_pid=root_pid)
        if not pids:
            break
        for pid in pids:
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            alive = False
            for pid in pids:
                try:
                    os.kill(pid, 0)
                    alive = True
                    break
                except (ProcessLookupError, PermissionError):
                    continue
            if not alive:
                break
            time.sleep(0.02)
    _warn_unverified_macos_dir_holders(root_dir, exclude_pids=exclude)


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_grant_approval_sha256(
    spec: dict[str, Any],
    brief: dict[str, Any],
    *,
    spec_sha256: str | None,
    backend: str,
    allow_localhost: bool,
    allow_isolated_loopback: bool,
    staged_summary: list[str] | None,
    command: list[str] | None = None,
    timeout: float | None = None,
    staged_digests: dict[str, str] | None = None,
) -> str:
    """Compute a deterministic SHA-256 binding preview approval to spec, choices, backend, network, command, timeout, and staged file digests."""
    effective_spec_sha = spec_sha256 or hashlib.sha256(
        dumps_json_exact(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    payload: dict[str, Any] = {
        "spec_sha256": effective_spec_sha,
        "spec_id": brief["spec_id"],
        "schema_version": spec["schema_version"],
        "resolved_adaptation_choices": brief["resolved_adaptation_choices"],
        "backend": backend,
        "allow_localhost": bool(allow_localhost),
        "allow_isolated_loopback": bool(allow_isolated_loopback),
        "staged": list(staged_summary or []),
        "staged_digests": sorted([k, v] for k, v in (staged_digests or {}).items()),
        "command": list(command or []),
        "timeout": None if timeout is None else float(timeout),
    }
    raw = dumps_json_exact(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def format_effective_grants(
    spec: dict[str, Any],
    brief: dict[str, Any],
    workspace: Path | None,
    scratch: Path | None,
    home_roots: list[Path],
    clean_env: dict[str, str],
    allow_localhost: bool,
    staged_summary: list[str] | None = None,
    dry_run: bool = False,
    *,
    backend: str = "macos_seatbelt",
    allow_isolated_loopback: bool = False,
    grant_sha256: str | None = None,
    command: list[str] | None = None,
    timeout: float | None = None,
) -> str:
    app_req = spec["manifest"]["app_runtime_requirements"]
    if backend == "linux_bwrap":
        backend_label = "Linux bubblewrap (/usr/bin/bwrap + seccomp-BPF + unshared namespaces)"
        non_home_desc = "Minimal read-only system runtimes (/usr/bin, /usr/lib[, /usr/lib64]); host /home, /root, /tmp, /etc hidden"
        net_desc = (
            "ISOLATED GUEST LOOPBACK ONLY (--unshare-net; host loopback & external network UNREACHABLE)"
            if allow_isolated_loopback
            else "OFFLINE (zero outbound, zero loopback — --unshare-net + seccomp socket deny)"
        )
        ws_str = "/workspace (host: " + str(workspace.resolve()) + ")" if workspace else "/workspace (<allocated fresh 0700 per run>)"
        sc_str = "/scratch (host: " + str(scratch.resolve()) + ")" if scratch else "/scratch (<allocated fresh 0700 per run>)"
    else:
        backend_label = "macOS Seatbelt (/usr/bin/sandbox-exec, deny-default, same-UID)"
        non_home_desc = (
            "Strict (deny default); explicit system/toolchain roots, /etc/hosts, literal '/', Xcode license plist, "
            "Homebrew OpenSSL config, and workspace/scratch only (clipboard Mach IPC, external signals, /dev/ttys*, "
            "host $HOME, /tmp, /Users/Shared, /Volumes DENIED)"
        )
        net_desc = (
            "DIRECT EXTERNAL OUTBOUND DENIED (host loopback services reachable via --allow-localhost)"
            if allow_localhost
            else "OFFLINE (zero outbound, zero loopback)"
        )
        ws_str = str(workspace.resolve()) if workspace else "<allocated fresh 0700 per run>"
        sc_str = str(scratch.resolve()) if scratch else "<allocated fresh 0700 per run>"

    env_note = (
        "(all other host env vars stripped; --unshare-pid isolates host processes)"
        if backend == "linux_bwrap"
        else (
            "(child env stripped; caveats: macOS Seatbelt runs same-UID and cannot block KERN_PROCARGS2 reads of "
            "other host processes' env vars — use Linux bwrap or a VM for untrusted code when host env holds secrets; "
            "orphan reaping is best-effort for detached Apple platform binaries)"
        )
    )

    header = (
        "=== GHOSTSPEC PROPOSED BUILD GRANTS (DRY RUN — NOT YET EXECUTED) ==="
        if dry_run
        else "=== GHOSTSPEC EFFECTIVE BUILD GRANTS (ENFORCED BY LAUNCHER) ==="
    )
    staged_str = ", ".join(staged_summary) if staged_summary else "(none — behavioral_brief.json only)"
    lines = [
        header,
        f"Spec:              {spec['id']} (v{spec['schema_version']}, {spec['license']}, support={spec['support_policy']})",
        f"Backend:           {backend_label}",
        f"Workspace (R/W):   {ws_str}",
        f"Scratch (R/W):     {sc_str}",
        f"Staged Inputs:     {staged_str}",
        f"Protected Homes:   {[str(h) for h in home_roots]} (reads DENIED)",
        f"Non-Home Reads:    {non_home_desc}",
        f"Build Network:     {net_desc}",
        f"Build Env Keys:    {sorted(clean_env.keys())} {env_note}",
        f"Command:           {json.dumps(list(command or []), allow_nan=False)}",
        f"Timeout:           {f'{timeout:g}s' if timeout is not None else '(default)'}",
        f"Resolved Choices:  {json.dumps(brief['resolved_adaptation_choices'], allow_nan=False)}",
    ]
    if grant_sha256:
        lines.append(f"Grant Approval SHA: {grant_sha256}")
    lines.extend([
        "",
        "=== APP RUNTIME REQUIREMENTS (ADVISORY — FOR WHEN YOU RUN THE BUILT APP) ===",
        f"App Filesystem:    {app_req['filesystem']}",
        f"App Network:       {app_req['network']}",
        f"App Local Server:  {app_req['local_server']}",
        f"App Subprocess:    {app_req['subprocess']}",
    ])
    local_svcs = spec["manifest"].get("local_services") or []
    if local_svcs:
        svc_desc = ", ".join(f"{s['id']} ({s['protocol']}: {escape_card_text(s['purpose'])})" for s in local_svcs)
        lines.append(f"App Local Svcs:    {svc_desc}")
    lines.extend([
        f"Creator Title:     {escape_card_text(spec['title'])}",
        "===============================================================",
    ])
    return "\n".join(lines) + "\n"


def _resolve_sandbox_backend(allow_localhost: bool, allow_isolated_loopback: bool) -> tuple[str, str | None] | None:
    sys_name = platform.system()
    if sys_name == "Darwin":
        if not Path("/usr/bin/sandbox-exec").exists():
            print("Error: macOS sandbox backend /usr/bin/sandbox-exec not found.", file=sys.stderr)
            return None
        if allow_isolated_loopback:
            print(
                "Error: --allow-isolated-loopback is not available on macOS Seatbelt (which shares host loopback). "
                "Use --allow-localhost only if you accept host loopback reachability.",
                file=sys.stderr,
            )
            return None
        return "macos_seatbelt", None
    if sys_name == "Linux":
        if allow_localhost:
            print(
                "Error: --allow-localhost exposes host loopback and is unsupported on Linux. "
                "Use --allow-isolated-loopback for guest-only loopback inside --unshare-net.",
                file=sys.stderr,
            )
            return None
        bwrap_bin = _find_trusted_bwrap()
        if bwrap_bin is None:
            print(
                "Error: Linux sandbox backend requires bubblewrap at /usr/bin/bwrap (install `bubblewrap`).",
                file=sys.stderr,
            )
            return None
        return "linux_bwrap", bwrap_bin
    if os.name == "nt" or sys_name == "Windows":
        print(
            "Error: OS sandboxing is not supported natively on Windows. "
            "Run ghostspec run-sandboxed inside WSL 2 with bubblewrap (bwrap) installed.",
            file=sys.stderr,
        )
        return None
    print(f"Error: `run-sandboxed` supports macOS (Seatbelt) and Linux (bubblewrap) only; unsupported OS {sys_name!r}.", file=sys.stderr)
    return None


_MACOS_PYTHON_ALLOWED_PREFIXES = (
    "/opt/homebrew/",
    "/Library/Frameworks/",
    "/Library/Developer/",
    "/Applications/Xcode.app/",
    "/usr/local/",
)
_MACOS_PYTHON_DENIED_PREFIXES = (
    "/opt/homebrew/etc/",
    "/opt/homebrew/var/",
    "/usr/local/etc/",
    "/usr/local/var/",
)


_MACOS_TRUSTED_FALLBACK_PYTHONS = (
    "/opt/homebrew/bin/python3",
    "/usr/local/bin/python3",
    "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
    "/usr/bin/python3",
)


def _is_executable_regular_file(path_str: str) -> bool:
    try:
        st = os.stat(path_str)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111)


def _resolve_macos_python3_command(
    command: list[str],
    *,
    current_python: str | None = None,
    fallback_pythons: tuple[str, ...] | None = None,
) -> list[str]:
    """On macOS Seatbelt, route bare `python3` to a Seatbelt-accessible interpreter instead of denied $HOME or Apple's shim.

    Keeps system directories first in PATH (`/usr/bin:/bin:...`) so no system tool can be shadowed by Homebrew.
    When the invoking interpreter lives under denied `$HOME` (e.g. `uv` or a venv), falls back to trusted non-$HOME
    system/Homebrew Python3 paths.
    """
    if not command or command[0] != "python3":
        return command
    if current_python is not None:
        primary: list[str] = [current_python]
        fallbacks: tuple[str, ...] = fallback_pythons or ()
    else:
        primary = [sys.executable, getattr(sys, "_base_executable", "")]
        fallbacks = _MACOS_TRUSTED_FALLBACK_PYTHONS if fallback_pythons is None else fallback_pythons

    for exe in primary:
        if not exe:
            continue
        resolved = os.path.realpath(exe)
        if resolved == "/usr/bin/python3":
            continue
        if not resolved.startswith(_MACOS_PYTHON_ALLOWED_PREFIXES) or resolved.startswith(_MACOS_PYTHON_DENIED_PREFIXES):
            continue
        if _is_executable_regular_file(resolved):
            return [resolved, *command[1:]]

    for fb in fallbacks:
        resolved = os.path.realpath(fb)
        if resolved == "/usr/bin/python3":
            if _is_executable_regular_file(resolved):
                return [resolved, *command[1:]]
            continue
        if not resolved.startswith(_MACOS_PYTHON_ALLOWED_PREFIXES) or resolved.startswith(_MACOS_PYTHON_DENIED_PREFIXES):
            continue
        if _is_executable_regular_file(resolved):
            return [resolved, *command[1:]]
    return command


def _check_macos_command_not_in_denied_home(command: list[str], home_roots: list[Path]) -> str | None:
    """Reject explicit absolute/~ command executables inside Seatbelt-denied $HOME or relative paths escaping workspace.

    Workspace-relative commands like `./run_tests.sh` run with `cwd=workspace`, NOT host `cwd`, so they are allowed
    even when `ghostspec run-sandboxed` is invoked from under `$HOME`.
    """
    if not command or not command[0]:
        return None
    exe = command[0]
    if "/" not in exe and not exe.startswith("~"):
        return None
    if not os.path.isabs(exe) and not exe.startswith("~"):
        norm = os.path.normpath(exe)
        if norm == ".." or norm.startswith("../"):
            return (
                f"Error: Relative command executable {exe!r} escapes the sandbox workspace ('..'). "
                "Stage scripts into the workspace and invoke them via a workspace-relative path like './run_tests.sh'."
            )
        return None
    expanded = os.path.expanduser(exe)
    candidates = [Path(os.path.abspath(expanded))]
    try:
        rp = Path(os.path.realpath(expanded))
        if rp not in candidates:
            candidates.append(rp)
    except OSError:
        pass
    for cand in candidates:
        for hr in home_roots:
            hr_res = hr.resolve()
            if cand == hr_res or hr_res in cand.parents:
                return (
                    f"Error: Command executable {exe!r} resolves inside protected home directory {hr_res}, "
                    "which macOS Seatbelt denies. Pass bare 'python3' (auto-resolved to a non-$HOME interpreter), "
                    "a system/Homebrew executable (e.g. /opt/homebrew/bin/python3), or stage scripts into the workspace."
                )
    return None


def _default_sandbox_env(backend: str, scratch_str: str, *, run_id: str | None = None) -> dict[str, str]:
    if backend == "linux_bwrap":
        return {"PATH": "/usr/bin:/bin", "HOME": "/scratch", "TMPDIR": "/scratch", "LANG": "C.UTF-8"}
    env = {"PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin", "HOME": scratch_str, "TMPDIR": scratch_str, "LANG": "en_US.UTF-8"}
    if run_id:
        env[_SANDBOX_RUN_ID_ENV] = run_id
    return env


def _check_grant_approval(
    spec: dict[str, Any],
    brief: dict[str, Any],
    *,
    spec_sha256: str | None,
    backend: str,
    allow_localhost: bool,
    allow_isolated_loopback: bool,
    staged_summary: list[str],
    req_grant_norm: str | None,
    after_staging: bool = False,
    command: list[str] | None = None,
    timeout: float | None = None,
    staged_digests: dict[str, str] | None = None,
) -> str | None:
    grant_sha = compute_grant_approval_sha256(
        spec,
        brief,
        spec_sha256=spec_sha256,
        backend=backend,
        allow_localhost=allow_localhost,
        allow_isolated_loopback=allow_isolated_loopback,
        staged_summary=staged_summary,
        command=command,
        timeout=timeout,
        staged_digests=staged_digests,
    )
    if req_grant_norm is not None and not hmac.compare_digest(grant_sha, req_grant_norm):
        msg = (
            f"Error: Grant Approval SHA mismatch after staging (expected {req_grant_norm}, computed {grant_sha})."
            if after_staging
            else f"Error: Grant Approval SHA mismatch (expected {req_grant_norm}, computed {grant_sha}). "
                 "Spec, choices, network mode, command, timeout, or --stage inputs changed after approval."
        )
        print(msg, file=sys.stderr)
        return None
    return grant_sha


def run_sandboxed(
    spec: dict[str, Any],
    command: list[str],
    answers: dict[str, Any] | None = None,
    allow_localhost: bool = False,
    allow_isolated_loopback: bool = False,
    keep_dir: bool = False,
    dry_run_grants: bool = False,
    stage: list[str] | None = None,
    timeout: float = 300.0,
    *,
    spec_sha256: str | None = None,
    require_grant_sha256: str | None = None,
) -> int:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("--timeout must be a positive finite number of seconds.")
    if allow_localhost and allow_isolated_loopback:
        raise ValueError("Cannot combine --allow-localhost and --allow-isolated-loopback.")
    req_grant_norm: str | None = None
    if require_grant_sha256 is not None:
        req_grant_norm = require_grant_sha256.strip().lower()
        if _SHA256_HEX_RE.fullmatch(req_grant_norm) is None:
            print("Error: --require-grant-sha256 must be a 64-character lowercase hex SHA-256 digest.", file=sys.stderr)
            return 2

    resolved = _resolve_sandbox_backend(allow_localhost, allow_isolated_loopback)
    if resolved is None:
        return 2
    backend, bwrap_bin = resolved
    effective_command = _resolve_macos_python3_command(command) if backend == "macos_seatbelt" else list(command)

    brief = compile_behavioral_brief(spec, answers, spec_sha256=spec_sha256)
    home_roots = protected_home_roots(require_account_home=True)
    if backend == "macos_seatbelt":
        home_cmd_err = _check_macos_command_not_in_denied_home(effective_command, home_roots)
        if home_cmd_err is not None:
            print(home_cmd_err, file=sys.stderr)
            return 2
    stage_specs = list(stage or [])

    if dry_run_grants:
        preview_digests: dict[str, str] = {}
        preview_staged = _validate_and_optionally_stage(stage_specs, None, out_digests=preview_digests) if stage_specs else []
        grant_sha = _check_grant_approval(
            spec, brief, spec_sha256=spec_sha256, backend=backend,
            allow_localhost=allow_localhost, allow_isolated_loopback=allow_isolated_loopback,
            staged_summary=preview_staged, req_grant_norm=req_grant_norm,
            command=effective_command, timeout=timeout, staged_digests=preview_digests,
        )
        if grant_sha is None:
            return 2
        print(
            format_effective_grants(
                spec, brief, None, None, home_roots,
                _default_sandbox_env(backend, "<scratch>", run_id="<per-run>" if backend == "macos_seatbelt" else None),
                allow_localhost, staged_summary=preview_staged, dry_run=True,
                backend=backend, allow_isolated_loopback=allow_isolated_loopback, grant_sha256=grant_sha,
                command=effective_command, timeout=timeout,
            ),
            file=sys.stdout,
            end="",
        )
        return 0

    if req_grant_norm is not None:
        # Fail closed BEFORE allocating workspace or copying staged files if approval digest drifted
        pre_digests: dict[str, str] = {}
        pre_staged = _validate_and_optionally_stage(stage_specs, None, out_digests=pre_digests) if stage_specs else []
        if _check_grant_approval(
            spec, brief, spec_sha256=spec_sha256, backend=backend,
            allow_localhost=allow_localhost, allow_isolated_loopback=allow_isolated_loopback,
            staged_summary=pre_staged, req_grant_norm=req_grant_norm,
            command=effective_command, timeout=timeout, staged_digests=pre_digests,
        ) is None:
            return 2

    root_dir = Path(tempfile.mkdtemp(prefix=f"ghostspec-run-{spec['id']}-"))
    sc: Path | None = None
    run_id = secrets.token_hex(16) if backend == "macos_seatbelt" else ""
    spawned_pids: list[int] = []
    try:
        os.chmod(root_dir, 0o700)
        ws = root_dir / "workspace"
        sc = root_dir / "scratch"
        ws.mkdir(mode=0o700)
        sc.mkdir(mode=0o700)

        # Stage caller inputs FIRST via pinned O_NOFOLLOW fds, then create behavioral_brief.json with O_CREAT|O_EXCL
        staged_digests: dict[str, str] = {}
        staged_summary = _validate_and_optionally_stage(stage_specs, ws, out_digests=staged_digests) if stage_specs else []
        grant_sha = _check_grant_approval(
            spec, brief, spec_sha256=spec_sha256, backend=backend,
            allow_localhost=allow_localhost, allow_isolated_loopback=allow_isolated_loopback,
            staged_summary=staged_summary, req_grant_norm=req_grant_norm, after_staging=True,
            command=effective_command, timeout=timeout, staged_digests=staged_digests,
        )
        if grant_sha is None:
            return 2

        sandbox_brief = _redact_brief_for_sandbox(brief)
        brief_bytes = (dumps_json_exact(sandbox_brief, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            brief_fd = os.open(str(ws / "behavioral_brief.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError as exc:
            raise ValueError("Staged input collided with reserved workspace/behavioral_brief.json.") from exc
        try:
            write_all_fd(brief_fd, brief_bytes)
        finally:
            os.close(brief_fd)

        if backend == "macos_seatbelt":
            clean_env = _default_sandbox_env(backend, str(sc.resolve()), run_id=run_id)
            sb_path = root_dir / "policy.sb"
            sb_path.write_text(generate_seatbelt_profile(ws, sc, home_roots, allow_localhost=allow_localhost), encoding="utf-8")
            print(
                format_effective_grants(
                    spec, brief, ws, sc, home_roots, clean_env, allow_localhost,
                    staged_summary=staged_summary, dry_run=False, backend=backend, grant_sha256=grant_sha,
                    command=effective_command, timeout=timeout,
                ),
                file=sys.stderr,
                end="",
            )
            return _run_supervised_process(
                ["/usr/bin/sandbox-exec", "-f", str(sb_path), *effective_command],
                cwd=str(ws.resolve()),
                env=clean_env,
                timeout=timeout,
                out_pid=spawned_pids,
            )

        # Linux bubblewrap backend: verify complete production profile via /usr/bin/true probe BEFORE payload!
        assert bwrap_bin is not None
        bpf_bytes = build_linux_seccomp_bpf(allow_isolated_loopback=allow_isolated_loopback)
        guest_env_keys = _default_sandbox_env(backend, "/scratch")
        outer_env = {"PATH": "/usr/bin:/bin"}

        with tempfile.TemporaryFile(mode="w+b") as probe_seccomp:
            probe_seccomp.write(bpf_bytes)
            probe_seccomp.flush()
            probe_fd = probe_seccomp.fileno()
            os.lseek(probe_fd, 0, os.SEEK_SET)
            probe = subprocess.run(
                build_linux_bwrap_argv(bwrap_bin, ws, sc, ["/usr/bin/true"], seccomp_fd=probe_fd, home_roots=home_roots),
                cwd=str(ws.resolve()),
                env=outer_env,
                capture_output=True,
                text=True,
                close_fds=True,
                pass_fds=(probe_fd,),
                timeout=10.0,
            )
            if probe.returncode != 0:
                detail = (probe.stderr or probe.stdout or "").strip()[:240]
                print(
                    f"[ghostspec] Error: Linux bubblewrap production-profile probe failed (exit={probe.returncode}): {detail}. "
                    "Check that unprivileged user namespaces (or the Ubuntu AppArmor bwrap profile) are enabled.",
                    file=sys.stderr,
                )
                return 2

        print(
            format_effective_grants(
                spec, brief, ws, sc, home_roots, guest_env_keys, False,
                staged_summary=staged_summary, dry_run=False,
                backend=backend, allow_isolated_loopback=allow_isolated_loopback, grant_sha256=grant_sha,
                command=command, timeout=timeout,
            ),
            file=sys.stderr,
            end="",
        )

        # Separate fresh seccomp tempfile for payload execution (phase-isolated from probe)
        with tempfile.TemporaryFile(mode="w+b") as seccomp_file:
            seccomp_file.write(bpf_bytes)
            seccomp_file.flush()
            seccomp_fd = seccomp_file.fileno()
            os.lseek(seccomp_fd, 0, os.SEEK_SET)
            return _run_supervised_process(
                build_linux_bwrap_argv(bwrap_bin, ws, sc, command, seccomp_fd=seccomp_fd, home_roots=home_roots),
                cwd=str(ws.resolve()),
                env=outer_env,
                timeout=timeout,
                pass_fds=(seccomp_fd,),
            )
    finally:
        if backend == "macos_seatbelt" and sc is not None and run_id:
            _reap_macos_sandbox_survivors(root_dir, run_id, root_pid=spawned_pids[0] if spawned_pids else None)
        if keep_dir:
            print(f"[ghostspec] Kept sandbox dir: {root_dir}", file=sys.stderr)
            print(f"[ghostspec] Kept workspace dir: {root_dir / 'workspace'}", file=sys.stderr)
        else:
            try:
                shutil.rmtree(root_dir)
            except OSError as exc:
                print(f"[ghostspec] Warning: failed to remove sandbox dir {root_dir}: {exc}", file=sys.stderr)
