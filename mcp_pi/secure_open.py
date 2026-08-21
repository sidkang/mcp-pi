"""Open files beneath a workspace root without TOCTOU path races.

Linux ``openat2(RESOLVE_BENEATH)`` resolves the whole path in one syscall
against a directory fd. Callers then ``fstat``/``read`` that same fd so a
concurrent symlink swap cannot change the inode after the check.
"""
from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path

from .paths import PathEscapeError, workspace_root_path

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
    """Return a path suitable for openat2 from the workspace directory fd.

    Relative paths are returned as given so the kernel, not Python, walks
    each component under ``RESOLVE_BENEATH``. Absolute paths must lexically
    stay inside the root and are converted to a relative openat2 operand.
    Lexical ``..`` that would leave the root is rejected before the syscall.
    """
    if "\x00" in user_path:
        raise PathEscapeError("path contains NUL")
    cleaned = user_path.strip()
    if not cleaned:
        raise PathEscapeError("path is empty")
    root = workspace_root_path(workspace_root)
    raw = Path(cleaned)
    candidate = raw if raw.is_absolute() else (root / raw)
    lexical = Path(os.path.normpath(str(candidate)))
    try:
        rel = lexical.relative_to(root)
    except ValueError as exc:
        raise PathEscapeError(f"path escapes workspace root: {user_path}") from exc
    if raw.is_absolute():
        text = rel.as_posix()
        return "." if text == "." else text
    return cleaned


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


def _openat2(dir_fd: int, pathname: str, *, flags: int, resolve: int) -> int:
    how = _OpenHow(flags=flags, mode=0, resolve=resolve)
    encoded = os.fsencode(pathname)
    native = getattr(os, "openat2", None)
    if native is not None:
        try:
            return int(native(dir_fd, pathname, {"flags": flags, "mode": 0, "resolve": resolve}))
        except TypeError:
            pass
        except OSError as exc:
            _reraise_open_error(pathname, exc.errno)
    libc_fn = getattr(_libc, "openat2", None)
    if libc_fn is not None:
        libc_fn.restype = ctypes.c_int
        ctypes.set_errno(0)
        ret = libc_fn(dir_fd, encoded, ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
        if ret < 0:
            _reraise_open_error(pathname, ctypes.get_errno())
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
        _reraise_open_error(pathname, ctypes.get_errno())
    return int(ret)


def _reraise_open_error(pathname: str, err: int | None) -> None:
    if err in {errno.ENOENT, errno.ENOTDIR}:
        raise FileNotFoundError(pathname)
    if err in {errno.EXDEV, errno.ELOOP, errno.ENXIO}:
        raise PathEscapeError(f"path escapes workspace root: {pathname}")
    if err == errno.ENOSYS:
        raise OSError(err, "openat2 is required for workspace file access", pathname)
    if err:
        raise OSError(err, os.strerror(err), pathname)
    raise OSError("openat2 failed", pathname)
