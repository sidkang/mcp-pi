"""Open files beneath a workspace root without TOCTOU path races.

Linux ``openat2(RESOLVE_BENEATH)`` resolves the whole path in one syscall
against a directory fd. Callers then ``fstat``/``read``/``write`` that same
fd so a concurrent symlink swap cannot change the inode after the check.
"""
from __future__ import annotations

import ctypes
import errno
import os
import stat
from pathlib import Path

from .paths import PathEscapeError, workspace_root_path


class NotRegularFileError(OSError):
    """Raised when the dest exists but is not a regular file."""

RESOLVE_NO_MAGICLINKS = 0x02
RESOLVE_BENEATH = 0x08
_SYS_OPENAT2 = 437

_libc = ctypes.CDLL(None, use_errno=True)
_syscall = _libc.syscall
_syscall.restype = ctypes.c_long


class _OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


def relative_under_root(workspace_root: str, user_path: str) -> str:
    """Return a lexical relative path suitable for openat2 from the workspace fd.

    Matches Pi/Node ``path.resolve``: ``.`` / ``..`` are collapsed. The
    result is the openat2 operand. The path is not stripped — trailing
    spaces are a valid filename. Mutation locks use ``mutation_lock_key``.
    """
    if "\x00" in user_path:
        raise PathEscapeError("path contains NUL")
    if user_path == "":
        raise PathEscapeError("path is empty")
    root = workspace_root_path(workspace_root)
    raw = Path(user_path)
    candidate = raw if raw.is_absolute() else (root / raw)
    lexical = Path(os.path.normpath(str(candidate)))
    try:
        rel = lexical.relative_to(root)
    except ValueError as exc:
        raise PathEscapeError(f"path escapes workspace root: {user_path}") from exc
    text = rel.as_posix()
    return "." if text == "." else text


def mutation_lock_key(workspace_root: str, user_path: str) -> str:
    """Lock key matching Pi's mutation queue: canonical path when it stays in-root.

    ``f``, ``./f``, and ``dir/../f`` already share a lexical key. If ``link.txt``
    points at ``real.txt`` inside the workspace, both lock as ``real.txt``.
    Paths that escape after symlink resolution keep the lexical key; openat2
    still rejects the I/O.
    """
    rel = relative_under_root(workspace_root, user_path)
    root = workspace_root_path(workspace_root)
    try:
        real = Path(os.path.realpath(root / rel))
        real_rel = real.relative_to(root)
    except (OSError, ValueError):
        return rel
    text = real_rel.as_posix()
    return "." if text == "." else text


def open_workspace_file(workspace_root: str, user_path: str) -> int:
    """Open ``user_path`` beneath ``workspace_root`` and return an fd.

    The fd is ``O_RDONLY|O_CLOEXEC|O_NONBLOCK`` so FIFOs cannot block the
    caller. The caller owns the fd and must close it.
    """
    rel = relative_under_root(workspace_root, user_path)
    root = workspace_root_path(workspace_root)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
    resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS
    try:
        dir_fd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError as exc:
        raise FileNotFoundError(user_path) from exc
    try:
        fd = _openat2(dir_fd, rel, flags=flags, resolve=resolve)
    finally:
        os.close(dir_fd)
    return fd


def split_parent_name(rel: str) -> tuple[str, str]:
    """Split an openat2 relative path into parent + final component."""
    parts = [part for part in rel.split("/") if part != ""]
    if not parts or parts == ["."]:
        raise PathEscapeError("cannot write the workspace root itself")
    name = parts[-1]
    if name in {".", ".."}:
        raise PathEscapeError(f"invalid write path: {rel}")
    parent_parts = parts[:-1]
    parent = "/".join(parent_parts) if parent_parts else "."
    return parent, name


def ensure_dir_beneath(root_fd: int, rel: str) -> int:
    """Create ``rel`` under ``root_fd`` if needed and return a directory fd.

    Each lookup uses ``openat2(RESOLVE_BENEATH)`` from the workspace root fd,
    not from a child fd, so ``foo/..`` cannot walk out of the root.
    """
    if rel in {"", "."}:
        return os.dup(root_fd)
    acc: list[str] = []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS
    for part in rel.split("/"):
        if part == "" or part == ".":
            continue
        acc.append(part)
        prefix = "/".join(acc)
        try:
            fd = _openat2(root_fd, prefix, flags=flags, resolve=resolve)
            os.close(fd)
            continue
        except FileNotFoundError:
            if part == "..":
                raise PathEscapeError(f"path escapes workspace root: {rel}") from None
        parent_prefix = "/".join(acc[:-1])
        parent_fd = (
            os.dup(root_fd)
            if parent_prefix in {"", "."}
            else _openat2(root_fd, parent_prefix, flags=flags, resolve=resolve)
        )
        try:
            try:
                os.mkdir(part, 0o755, dir_fd=parent_fd)
            except FileExistsError:
                pass
        finally:
            os.close(parent_fd)
        fd = _openat2(root_fd, prefix, flags=flags, resolve=resolve)
        os.close(fd)
    return _openat2(root_fd, "/".join(acc), flags=flags, resolve=resolve)


def write_workspace_bytes(workspace_root: str, user_path: str, data: bytes) -> None:
    """Create or overwrite ``user_path`` beneath the workspace.

    Pi's ``write`` is ``mkdir`` + ``writeFile`` (O_CREAT|O_TRUNC, follows
    in-workspace dest symlinks, keeps the target inode/mode). Parents are
    created with ``mkdirat`` + ``openat2(RESOLVE_BENEATH)``; the file itself
    is opened the same way so a parent symlink swap cannot escape.
    """
    rel = relative_under_root(workspace_root, user_path)
    if rel in {".", ""}:
        raise PathEscapeError("cannot write the workspace root itself")
    parent_rel, _name = split_parent_name(rel)
    root = workspace_root_path(workspace_root)
    root_fd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        parent_fd = ensure_dir_beneath(root_fd, parent_rel)
        os.close(parent_fd)
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_TRUNC
            | os.O_CLOEXEC
            | os.O_NONBLOCK
            | os.O_NOCTTY
        )
        fd = _openat2(
            root_fd,
            rel,
            flags=flags,
            resolve=RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
            mode=0o644,
        )
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise IsADirectoryError(rel)
            if not stat.S_ISREG(st.st_mode):
                raise NotRegularFileError(errno.EINVAL, "not a regular file", rel)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        os.close(root_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write", fd)
        view = view[written:]


def _openat2(dir_fd: int, pathname: str, *, flags: int, resolve: int, mode: int = 0) -> int:
    how = _OpenHow(flags=flags, mode=mode, resolve=resolve)
    encoded = os.fsencode(pathname)
    native = getattr(os, "openat2", None)
    if native is not None:
        try:
            return int(
                native(dir_fd, pathname, {"flags": flags, "mode": mode, "resolve": resolve})
            )
        except TypeError:
            pass
        except OSError as exc:
            _reraise_open_error(pathname, exc.errno, flags=flags)
    libc_fn = getattr(_libc, "openat2", None)
    if libc_fn is not None:
        libc_fn.restype = ctypes.c_int
        ctypes.set_errno(0)
        ret = libc_fn(dir_fd, encoded, ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
        if ret < 0:
            _reraise_open_error(pathname, ctypes.get_errno(), flags=flags)
        return int(ret)
    ctypes.set_errno(0)
    ret = _syscall(
        ctypes.c_long(_SYS_OPENAT2),
        ctypes.c_int(dir_fd),
        ctypes.c_char_p(encoded),
        ctypes.byref(how),
        ctypes.c_size_t(ctypes.sizeof(_OpenHow)),
    )
    if ret < 0:
        _reraise_open_error(pathname, ctypes.get_errno(), flags=flags)
    return int(ret)


def _reraise_open_error(pathname: str, err: int | None, *, flags: int = 0) -> None:
    if err == errno.ENOENT:
        raise FileNotFoundError(pathname)
    if err == errno.ENOTDIR:
        if flags & os.O_DIRECTORY:
            raise NotADirectoryError(pathname)
        raise FileNotFoundError(pathname)
    if err == errno.EISDIR:
        raise IsADirectoryError(pathname)
    if err in {errno.EXDEV, errno.ELOOP}:
        raise PathEscapeError(f"path escapes workspace root: {pathname}")
    if err == errno.ENXIO:
        raise NotRegularFileError(err, "not a regular file", pathname)
    if err == errno.ENOSYS:
        raise OSError(err, "openat2 is required for workspace file access", pathname)
    if err:
        raise OSError(err, os.strerror(err), pathname)
    raise OSError("openat2 failed", pathname)
