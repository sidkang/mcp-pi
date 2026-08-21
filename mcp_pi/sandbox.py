"""Filesystem sandbox for tool subprocesses.

Workspace bind mounts are owned by container uid 0 in this rootless Docker
setup (that is the host dockerd user). Tools must keep that uid/gid so
files stay usable on the host. Privilege separation is Landlock in the
bash child: same uid, no access to ``/data`` (OAuth password and tokens).
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path

PR_SET_NO_NEW_PRIVS = 38
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1

LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14
LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15

_FS_ABI1 = (
    LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
)

_RO_EXEC = (
    LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
)

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long
_libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
_libc.prctl.restype = ctypes.c_int


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class SandboxError(RuntimeError):
    """Landlock could not be applied to a tool subprocess."""


def landlock_abi_version() -> int:
    ctypes.set_errno(0)
    abi = _libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        None,
        ctypes.c_size_t(0),
        ctypes.c_uint(LANDLOCK_CREATE_RULESET_VERSION),
    )
    if abi < 0:
        raise SandboxError(f"landlock is unavailable: {os.strerror(ctypes.get_errno())}")
    return int(abi)


def _handled_access(abi: int) -> int:
    handled = _FS_ABI1
    if abi >= 2:
        handled |= LANDLOCK_ACCESS_FS_REFER
    if abi >= 3:
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE
    if abi >= 5:
        handled |= LANDLOCK_ACCESS_FS_IOCTL_DEV
    return handled


def _rw_access(handled: int) -> int:
    return handled


def _ro_exec_access(handled: int) -> int:
    access = _RO_EXEC
    if handled & LANDLOCK_ACCESS_FS_REFER:
        access |= LANDLOCK_ACCESS_FS_REFER
    return access & handled


def _dev_access(handled: int) -> int:
    access = (
        LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
    )
    if handled & LANDLOCK_ACCESS_FS_IOCTL_DEV:
        access |= LANDLOCK_ACCESS_FS_IOCTL_DEV
    return access & handled


def _syscall_or_raise(name: str, result: int) -> int:
    if result < 0:
        raise SandboxError(f"{name}: {os.strerror(ctypes.get_errno())}")
    return int(result)


def _add_path_rule(ruleset_fd: int, path: Path, allowed: int) -> None:
    flags = os.O_PATH | os.O_CLOEXEC | os.O_DIRECTORY
    fd = os.open(path, flags)
    try:
        attr = _PathBeneathAttr(allowed_access=allowed, parent_fd=fd)
        ctypes.set_errno(0)
        _syscall_or_raise(
            f"landlock_add_rule({path})",
            _libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint(LANDLOCK_RULE_PATH_BENEATH),
                ctypes.byref(attr),
                ctypes.c_uint(0),
            ),
        )
    finally:
        os.close(fd)


def _existing_dirs(paths: list[str]) -> list[Path]:
    seen: set[str] = set()
    out: list[Path] = []
    for raw in paths:
        path = Path(raw)
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if not resolved.is_dir():
            continue
        key = str(resolved)
        if key in seen:
            continue
        seen.add(key)
        out.append(resolved)
    return out


def bash_allowed_paths(workspace_root: str) -> tuple[list[Path], list[Path], list[Path]]:
    """Return (rw dirs, ro/exec dirs, device dirs) that exist."""
    workspace = Path(workspace_root).resolve()
    rw = _existing_dirs([str(workspace), "/tmp", "/var/tmp"])
    ro = _existing_dirs(
        [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/lib32",
            "/etc",
            "/usr/local",
        ]
    )
    dev = _existing_dirs(["/dev"])
    return rw, ro, dev


def apply_bash_landlock(workspace_root: str) -> None:
    """Restrict the current thread to workspace plus system dirs. Deny ``/data``."""
    abi = landlock_abi_version()
    handled = _handled_access(abi)
    rw_dirs, ro_dirs, dev_dirs = bash_allowed_paths(workspace_root)
    if not rw_dirs:
        raise SandboxError("workspace root is not a directory")

    attr = _RulesetAttr(handled_access_fs=handled)
    ctypes.set_errno(0)
    ruleset_fd = _syscall_or_raise(
        "landlock_create_ruleset",
        _libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)),
            ctypes.c_uint(0),
        ),
    )
    try:
        rw_access = _rw_access(handled)
        ro_access = _ro_exec_access(handled)
        dev_access = _dev_access(handled)
        for path in rw_dirs:
            _add_path_rule(ruleset_fd, path, rw_access)
        for path in ro_dirs:
            _add_path_rule(ruleset_fd, path, ro_access)
        for path in dev_dirs:
            _add_path_rule(ruleset_fd, path, dev_access)
        if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise SandboxError(f"PR_SET_NO_NEW_PRIVS: {os.strerror(ctypes.get_errno())}")
        ctypes.set_errno(0)
        _syscall_or_raise(
            "landlock_restrict_self",
            _libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint(0),
            ),
        )
    finally:
        os.close(ruleset_fd)


def bash_preexec(workspace_root: str):
    """``subprocess.Popen(preexec_fn=...)`` hook. Runs in the child, same uid."""

    def _preexec() -> None:
        apply_bash_landlock(workspace_root)

    return _preexec
