"""Descriptor-pinned, symlink-safe atomic filesystem helpers (POSIX macOS & Linux, plus safe Windows fallback)."""

from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import platform
import secrets
import stat
from pathlib import Path
from typing import NoReturn

_DARWIN_RENAME_SWAP = 0x00000002
_LINUX_RENAME_EXCHANGE = 2
_LINUX_SYS_RENAMEAT2 = {
    "x86_64": 316,
    "amd64": 316,
    "aarch64": 276,
    "arm64": 276,
}
_WIN_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})
_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def is_windows_reparse_or_symlink(st: os.stat_result) -> bool:
    """Return True if `st` represents a symlink or Windows NTFS junction/reparse point."""
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR)


def _check_windows_component(comp: str, target: Path, *, is_leaf: bool) -> None:
    if not comp or comp in (".", "..") or "/" in comp or "\\" in comp:
        raise ValueError(f"Invalid output path component {comp!r}: {target}")
    if any(ord(ch) < 0x20 for ch in comp) or ":" in comp:
        raise ValueError(f"Invalid characters in Windows output path component {comp!r}: {target}")
    if is_leaf and (comp.endswith(".") or comp.endswith(" ")):
        raise ValueError(f"Invalid trailing dot/space in Windows output leaf name {comp!r}: {target}")
    stem = comp.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WIN_RESERVED_NAMES:
        raise ValueError(f"Refusing Windows reserved device name {comp!r} in output path: {target}")


def validate_windows_filename(comp: str, target: Path, *, is_leaf: bool = True) -> None:
    _check_windows_component(comp, target, is_leaf=is_leaf)


def prepare_windows_parent_dir(target: Path, *, create_missing: bool = False) -> tuple[Path, str]:
    """Validate target path on Windows (rejecting '..', UNC/device paths, reserved names, and symlink/reparse ancestors).

    Creates missing parent directories when `create_missing=True` and returns `(abs_parent, leaf_name)`.
    """
    raw_str = str(target)
    if raw_str.startswith(("\\\\", "//")):
        raise ValueError(f"UNC and device output paths are not allowed: {target}")
    if ".." in target.parts:
        raise ValueError(f"Parent traversal '..' is not allowed in output path: {target}")
    leaf = target.name
    _check_windows_component(leaf, target, is_leaf=True)

    abs_target = Path(os.path.abspath(raw_str))
    abs_parent = abs_target.parent
    drive = abs_parent.drive
    if not drive or drive.startswith("\\\\") or not abs_parent.root:
        raise ValueError(f"Unsupported Windows output path: {target}")

    cur = Path(drive + abs_parent.root)
    for comp in abs_parent.parts[1:]:
        if comp in ("", "."):
            continue
        _check_windows_component(comp, target, is_leaf=False)
        cur = cur / comp
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if not create_missing:
                raise ValueError(f"Output parent directory does not exist: {abs_parent}") from None
            with contextlib.suppress(FileExistsError):
                os.mkdir(cur)
            try:
                st = os.lstat(cur)
            except OSError as exc:
                raise ValueError(f"Could not create output parent component {comp!r}: {exc}") from exc
        except OSError as exc:
            raise ValueError(f"Could not inspect output parent component {comp!r}: {exc}") from exc
        if is_windows_reparse_or_symlink(st) or not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Refusing symlink, junction, or non-directory ancestor {comp!r} in output path: {target}")
    return abs_parent, leaf


def _check_existing_windows_regular(target: Path, out_path: Path, *, force: bool) -> None:
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return
    if is_windows_reparse_or_symlink(st) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular destination (symlink, junction, directory, or device): {out_path}")
    if not force:
        raise ValueError(f"Destination {out_path} already exists (pass --force to replace).")


def _write_atomic_file_windows(
    out_path: Path,
    data: bytes,
    *,
    force: bool = True,
    create_parents: bool = False,
    prefix: str = ".ghostspec-tmp-",
) -> None:
    abs_parent, leaf = prepare_windows_parent_dir(out_path, create_missing=create_parents)
    target = abs_parent / leaf
    _check_existing_windows_regular(target, out_path, force=force)

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    tmp_path: Path | None = None
    fd: int | None = None
    for _ in range(16):
        cand = abs_parent / f"{prefix}{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(str(cand), open_flags, 0o600)
            tmp_path = cand
            break
        except FileExistsError:
            continue
    if fd is None or tmp_path is None:
        raise OSError("Could not allocate exclusive temporary output file.")

    committed = False
    try:
        try:
            write_all_fd(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

        if force:
            _check_existing_windows_regular(target, out_path, force=True)
            os.replace(str(tmp_path), str(target))
            committed = True
        else:
            try:
                os.link(str(tmp_path), str(target))
                committed = True
            except FileExistsError as exc:
                raise ValueError(f"Destination {out_path} already exists (pass --force to replace).") from exc
            except OSError as exc:
                if exc.errno not in {errno.EPERM, errno.EACCES, errno.ENOTSUP, errno.EINVAL, errno.EXDEV}:
                    raise
                try:
                    os.rename(str(tmp_path), str(target))
                    committed = True
                except FileExistsError as exc2:
                    raise ValueError(f"Destination {out_path} already exists (pass --force to replace).") from exc2
            else:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
    finally:
        if not committed:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def write_all_fd(fd: int, data: bytes) -> None:
    """Write the complete byte buffer to `fd`, looping on partial writes."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def fsync_dir_fd(dir_fd: int) -> None:
    """Best-effort fsync on a valid directory descriptor (propagates EBADF)."""
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in {errno.EINVAL, errno.EROFS, errno.EOPNOTSUPP}:
            raise


def _raise_parent_open_error(comp: str, target: Path, exc: OSError) -> NoReturn:
    if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
        raise ValueError(f"Refusing symlink or non-directory ancestor {comp!r} in output path: {target}") from exc
    raise ValueError(f"Could not open output parent component {comp!r}: {exc}") from exc


def open_pinned_parent_dir(
    target: Path,
    *,
    create_missing: bool = False,
    dir_mode: int = 0o755,
) -> tuple[int, str, Path]:
    """Walk target's parent ancestors with O_NOFOLLOW|O_DIRECTORY and return (parent_fd, leaf_name, abs_parent).

    Rejects '..' components, empty/reserved leaf names, and symlink ancestors (allowing only
    canonical macOS root symlinks /var -> /private/var and /tmp -> /private/tmp).
    """
    if ".." in target.parts:
        raise ValueError(f"Parent traversal '..' is not allowed in output path: {target}")
    raw_name = target.name
    if not raw_name or raw_name in (".", "..") or os.sep in raw_name or "/" in raw_name:
        raise ValueError(f"Invalid output leaf name: {target}")

    abs_target = Path(os.path.abspath(str(target)))
    abs_parent = abs_target.parent
    parts = abs_parent.parts
    if not parts or parts[0] != os.sep:
        raise ValueError(f"Unsupported output path: {target}")

    rest = list(parts[1:])
    if platform.system() == "Darwin" and rest and rest[0] in {"var", "tmp"} and Path(os.sep + rest[0]).is_symlink():
        rest = ["private", *rest]

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    cur_fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for comp in rest:
            if comp in ("", "."):
                continue
            if comp == "..":
                raise ValueError(f"Parent traversal '..' is not allowed in output path: {target}")
            try:
                next_fd = os.open(comp, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create_missing:
                    raise ValueError(f"Output parent directory does not exist: {abs_parent}") from None
                created = False
                with contextlib.suppress(FileExistsError):
                    os.mkdir(comp, dir_mode, dir_fd=cur_fd)
                    created = True
                if created:
                    fsync_dir_fd(cur_fd)
                try:
                    next_fd = os.open(comp, flags, dir_fd=cur_fd)
                except OSError as exc:
                    _raise_parent_open_error(comp, target, exc)
            except OSError as exc:
                _raise_parent_open_error(comp, target, exc)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd, raw_name, abs_parent
    except Exception:
        os.close(cur_fd)
        raise


def is_exclusive_user_parent(parent_fd: int) -> bool:
    """Return True iff `parent_fd` is a directory owned by the current UID and not group/world writable."""
    st = os.fstat(parent_fd)
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and (stat.S_IMODE(st.st_mode) & 0o022) == 0


def create_private_stage_dir(parent_fd: int, prefix: str) -> tuple[str, int]:
    """Create and pin a private 0700 staging directory under `parent_fd`, normalizing setgid bits and verifying ownership/mode."""
    uid = os.getuid()
    stage_name: str | None = None
    for _ in range(16):
        cand = f"{prefix}{secrets.token_hex(8)}"
        try:
            os.mkdir(cand, 0o700, dir_fd=parent_fd)
            stage_name = cand
            break
        except FileExistsError:
            continue
    if stage_name is None:
        raise OSError("Could not allocate exclusive private staging directory.")

    stage_fd = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        st = os.fstat(stage_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
            raise OSError("Private staging directory failed ownership verification.")
        # Normalize any inherited setgid bit (e.g. 02700 on Linux setgid parent) through the pinned FD
        os.fchmod(stage_fd, 0o700)
        st2 = os.fstat(stage_fd)
        if stat.S_IMODE(st2.st_mode) != 0o700:
            raise OSError("Private staging directory failed 0700 mode verification.")
        return stage_name, stage_fd
    except Exception:
        os.close(stage_fd)
        with contextlib.suppress(OSError):
            os.rmdir(stage_name, dir_fd=parent_fd)
        raise


def atomic_swap_dirs(src_dir_fd: int, name_a: str, dst_dir_fd: int, name_b: str) -> bool:
    """Atomically exchange `name_a` under `src_dir_fd` with `name_b` under `dst_dir_fd` (zero empty window).

    Returns True on atomic exchange, False if the kernel/filesystem does not support atomic swap
    (ENOTSUP/ENOSYS/EINVAL/EOPNOTSUPP). Raises OSError on other failures.
    """
    sys_name = platform.system()
    a_b = os.fsencode(name_a)
    b_b = os.fsencode(name_b)
    libc = ctypes.CDLL(None, use_errno=True)

    if sys_name == "Darwin" and hasattr(libc, "renameatx_np"):
        fn = libc.renameatx_np
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        rc = fn(src_dir_fd, a_b, dst_dir_fd, b_b, _DARWIN_RENAME_SWAP)
    elif sys_name == "Linux":
        if hasattr(libc, "renameat2"):
            fn = libc.renameat2
            fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            fn.restype = ctypes.c_int
            rc = fn(src_dir_fd, a_b, dst_dir_fd, b_b, _LINUX_RENAME_EXCHANGE)
        else:
            nr = _LINUX_SYS_RENAMEAT2.get(platform.machine().lower())
            if nr is None or not hasattr(libc, "syscall"):
                return False
            sc = libc.syscall
            sc.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            sc.restype = ctypes.c_long
            rc = int(sc(nr, src_dir_fd, a_b, dst_dir_fd, b_b, _LINUX_RENAME_EXCHANGE))
    else:
        return False

    if rc == 0:
        return True
    err = ctypes.get_errno()
    if err in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL}:
        return False
    raise OSError(err, os.strerror(err), name_a)


def cleanup_dir_fd_entries(
    parent_fd: int,
    dir_name: str,
    *,
    expected_files: set[str],
    expected_identity: tuple[int, int] | None = None,
) -> tuple[bool, list[str]]:
    """Descriptor-relative cleanup of ONLY verified regular files inside `dir_name` under `parent_fd`.

    Intended to operate on a directory inside a private 0700 staging parent (exclusive namespace).
    Never resolves paths from root and never deletes unexpected entries or a substituted directory
    inode. Returns `(removed_dir, preserved_entries)`.
    """
    try:
        dfd = os.open(dir_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except FileNotFoundError:
        return True, []
    try:
        uid = os.getuid()
        st_dir = os.fstat(dfd)
        if expected_identity is not None and (st_dir.st_dev, st_dir.st_ino) != expected_identity:
            return False, ["<directory-inode-changed>"]
        if st_dir.st_uid != uid:
            return False, ["<directory-owner-mismatch>"]
        preserved: list[str] = []
        for entry in os.listdir(dfd):
            if entry not in expected_files:
                preserved.append(entry)
                continue
            try:
                st_e = os.lstat(entry, dir_fd=dfd)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st_e.st_mode) or st_e.st_uid != uid or st_e.st_nlink != 1:
                preserved.append(entry)
                continue
            os.unlink(entry, dir_fd=dfd)
        remaining = os.listdir(dfd)
        if remaining:
            return False, sorted(set(preserved) | set(remaining))
    finally:
        os.close(dfd)

    try:
        os.rmdir(dir_name, dir_fd=parent_fd)
    except OSError:
        return False, ["<rmdir-failed>"]
    return True, []


def _check_existing_regular_destination(parent_fd: int, leaf: str, out_path: Path, *, force: bool) -> None:
    try:
        st = os.lstat(leaf, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular destination (symlink, directory, FIFO, socket, or device): {out_path}")
    if not force:
        raise ValueError(f"Destination {out_path} already exists (pass --force to replace).")


def write_atomic_file_nofollow(
    out_path: Path,
    data: bytes,
    *,
    mode: int = 0o600,
    force: bool = True,
    create_parents: bool = False,
    prefix: str = ".ghostspec-tmp-",
) -> None:
    """Atomically write bytes to `out_path` via an ownership- and mode-verified private 0700 staging dir.

    Rejects symlink ancestors and any existing non-regular target (symlink, dir, FIFO, socket, device).
    Stages inside a verified private 0700 directory so concurrent writers in a shared parent cannot
    substitute the staged source entry between write/fchmod/fsync and commit, and only cleans up
    entries created by this invocation.
    """
    if os.name == "nt":
        _write_atomic_file_windows(out_path, data, force=force, create_parents=create_parents, prefix=prefix)
        return

    parent_fd, leaf, _abs_parent = open_pinned_parent_dir(out_path, create_missing=create_parents)
    stage_dir: str | None = None
    stage_fd: int | None = None
    staged_name = "payload.tmp"
    created_payload = False
    try:
        _check_existing_regular_destination(parent_fd, leaf, out_path, force=force)
        stage_dir, stage_fd = create_private_stage_dir(parent_fd, prefix)

        fd = os.open(staged_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=stage_fd)
        created_payload = True
        try:
            write_all_fd(fd, data)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)

        exclusive_parent = is_exclusive_user_parent(parent_fd)
        if force and exclusive_parent:
            _check_existing_regular_destination(parent_fd, leaf, out_path, force=True)
            os.replace(staged_name, leaf, src_dir_fd=stage_fd, dst_dir_fd=parent_fd)
            created_payload = False
        else:
            # No-force OR shared/group/world-writable parent: ALWAYS commit via atomic kernel no-clobber os.link
            try:
                os.link(staged_name, leaf, src_dir_fd=stage_fd, dst_dir_fd=parent_fd)
            except FileExistsError as exc:
                if force and not exclusive_parent:
                    raise ValueError(
                        f"Refusing forced replacement inside shared/group/world-writable parent directory: {out_path}"
                    ) from exc
                raise ValueError(f"Destination {out_path} already exists (pass --force to replace).") from exc
            finally:
                if created_payload:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(staged_name, dir_fd=stage_fd)
                    created_payload = False
        fsync_dir_fd(parent_fd)
    finally:
        if stage_fd is not None:
            if created_payload:
                with contextlib.suppress(OSError):
                    os.unlink(staged_name, dir_fd=stage_fd)
            os.close(stage_fd)
        if stage_dir is not None:
            with contextlib.suppress(OSError):
                os.rmdir(stage_dir, dir_fd=parent_fd)
        os.close(parent_fd)
