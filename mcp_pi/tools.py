"""Pi-style filesystem and shell tools implemented directly against workspace_root."""
from __future__ import annotations

import os
import signal
import subprocess
from datetime import datetime, timezone
from subprocess import SubprocessError
from typing import Any, Final

from typing_extensions import TypedDict

from . import __version__
from .paths import PathEscapeError, resolve_workspace_path, workspace_root_path
from .sandbox import SandboxError, bash_preexec
from .settings import SERVICE_NAME, Settings, subprocess_env

_MAX_BASH_OUTPUT_CHARS: Final[int] = 200_000
_MAX_BASH_TIMEOUT_SECONDS: Final[int] = 600
_DEFAULT_BASH_TIMEOUT_MS: Final[int] = 120_000
_BINARY_SAMPLE_BYTES: Final[int] = 8192


class ToolError(ValueError):
    """User-facing tool failure."""


class HealthResult(TypedDict):
    service: str
    version: str
    status: str
    timestamp_utc: str
    workspace_root: str


class BashResult(TypedDict):
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool


def health(settings: Settings) -> HealthResult:
    return {
        "service": SERVICE_NAME,
        "version": __version__,
        "status": "ok",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace_root": settings.workspace_root,
    }


def _looks_binary(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    # High ratio of non-text control bytes (excluding common whitespace).
    control = sum(1 for b in sample if b < 9 or (13 < b < 32) or b == 127)
    return (control / len(sample)) > 0.30


def read_file(
    settings: Settings,
    path: str,
    *,
    offset: int | None = None,
    limit: int | None = None,
) -> str:
    target = resolve_workspace_path(settings.workspace_root, path)
    if not target.exists():
        raise ToolError(f"file not found: {path}")
    if target.is_dir():
        raise ToolError(f"path is a directory; use bash (e.g. ls) instead: {path}")
    if not target.is_file():
        raise ToolError(f"not a regular file: {path}")

    raw = target.read_bytes()
    sample = raw[:_BINARY_SAMPLE_BYTES]
    if _looks_binary(sample):
        raise ToolError(f"refusing to read binary or nul-heavy file: {path}")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ToolError(f"file is not valid UTF-8 text: {path}") from exc

    lines = text.splitlines(keepends=True)
    start = 0 if offset is None else offset
    if start < 0:
        raise ToolError("offset must be >= 0")
    if limit is not None and limit < 0:
        raise ToolError("limit must be >= 0")
    end = len(lines) if limit is None else min(len(lines), start + limit)
    selected = lines[start:end]
    header = f"# {path} lines {start + 1}-{end} of {len(lines)}\n"
    return header + "".join(selected)


def write_file(settings: Settings, path: str, content: str) -> str:
    target = resolve_workspace_path(settings.workspace_root, path)
    root = workspace_root_path(settings.workspace_root)
    if target == root:
        raise ToolError("cannot write the workspace root itself")
    if target.exists() and target.is_dir():
        raise ToolError(f"path is a directory: {path}")

    parent = target.parent
    try:
        parent.relative_to(root)
    except ValueError as exc:
        raise PathEscapeError(f"parent path escapes workspace root: {path}") from exc
    parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return f"wrote {len(content)} characters to {path}"


def _normalize_edits(edits: list[dict[str, Any]]) -> list[tuple[str, str]]:
    normalized: list[tuple[str, str]] = []
    for index, edit in enumerate(edits):
        if not isinstance(edit, dict):
            raise ToolError(f"edits[{index}] must be an object")
        old = edit.get("oldText", edit.get("old_text"))
        new = edit.get("newText", edit.get("new_text"))
        if not isinstance(old, str) or not isinstance(new, str):
            raise ToolError(f"edits[{index}] requires oldText/newText strings")
        if old == "":
            raise ToolError(f"edits[{index}].oldText must not be empty")
        normalized.append((old, new))
    return normalized


def edit_file(settings: Settings, path: str, edits: list[dict[str, Any]]) -> str:
    target = resolve_workspace_path(settings.workspace_root, path)
    if not target.exists():
        raise ToolError(f"file not found: {path}")
    if target.is_dir():
        raise ToolError(f"path is a directory: {path}")
    if not target.is_file():
        raise ToolError(f"not a regular file: {path}")

    try:
        original = target.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ToolError(f"file is not valid UTF-8 text: {path}") from exc

    pairs = _normalize_edits(edits)
    if not pairs:
        raise ToolError("edits must not be empty")

    current = original
    for index, (old, new) in enumerate(pairs):
        count = current.count(old)
        if count == 0:
            raise ToolError(f"edits[{index}].oldText matched 0 times; file left unchanged")
        if count > 1:
            raise ToolError(
                f"edits[{index}].oldText matched {count} times (must be unique); file left unchanged"
            )
        current = current.replace(old, new, 1)

    target.write_text(current, encoding="utf-8")
    return f"applied {len(pairs)} edit(s) to {path}"


def _truncate(text: str, limit: int = _MAX_BASH_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit] + f"\n...[truncated {len(text) - limit} chars]", True


def bash(
    settings: Settings,
    command: str,
    *,
    timeout_ms: int = _DEFAULT_BASH_TIMEOUT_MS,
) -> BashResult:
    if not isinstance(command, str) or not command.strip():
        raise ToolError("command must be a non-empty string")
    if timeout_ms <= 0:
        raise ToolError("timeout_ms must be > 0")

    root = workspace_root_path(settings.workspace_root)
    root.mkdir(parents=True, exist_ok=True)

    wait_seconds = min(timeout_ms / 1000.0 + 1.0, float(_MAX_BASH_TIMEOUT_SECONDS))
    # Non-login: Landlock does not allow /root, and bash -lc would warn
    # "bash: /root/.profile: Permission denied" on every call. PATH comes
    # from the process environment, not a profile.
    popen_kwargs: dict[str, Any] = {
        "args": ["bash", "--noprofile", "--norc", "-c", command],
        "cwd": str(root),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "start_new_session": True,
        "env": subprocess_env(),
        "preexec_fn": bash_preexec(str(root)),
    }
    try:
        proc = subprocess.Popen(**popen_kwargs)
    except SubprocessError as exc:
        raise ToolError(f"bash sandbox failed: {exc}") from exc
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=wait_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
        return {
            "exit_code": None,
            "stdout": _truncate(stdout or "")[0],
            "stderr": _truncate((stderr or "") + f"\ncommand timed out after {timeout_ms}ms")[0],
            "timed_out": True,
            "truncated": False,
        }

    out, out_trunc = _truncate(stdout or "")
    err, err_trunc = _truncate(stderr or "")
    return {
        "exit_code": proc.returncode,
        "stdout": out,
        "stderr": err,
        "timed_out": timed_out,
        "truncated": out_trunc or err_trunc,
    }
