"""Pi-style filesystem and shell tools implemented directly against workspace_root."""
from __future__ import annotations

import asyncio
import os
import signal
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Iterator

from typing_extensions import TypedDict

from . import __version__
from .paths import PathEscapeError, workspace_root_path
from .sandbox import bash_preexec
from .secure_open import (
    NotRegularFileError,
    open_workspace_file,
    relative_under_root,
    write_workspace_bytes,
)
from .settings import SERVICE_NAME, Settings, bash_subprocess_env

_MAX_BASH_OUTPUT_BYTES: Final[int] = 50_000
_MAX_BASH_TIMEOUT_SECONDS: Final[int] = 600
_DEFAULT_BASH_TIMEOUT_MS: Final[int] = 120_000
_MAX_READ_BYTES: Final[int] = 5 * 1024 * 1024
_DEFAULT_READ_MAX_LINES: Final[int] = 2000
_DEFAULT_READ_MAX_BYTES: Final[int] = 50 * 1024
_MAX_WRITE_CHARS: Final[int] = 5 * 1024 * 1024
_STREAM_CHUNK: Final[int] = 65_536
_PNG_SIGNATURE: Final[bytes] = b"\x89PNG\r\n\x1a\n"

_path_lock_guard = threading.Lock()
_path_locks: dict[str, tuple[threading.RLock, int]] = {}


class ToolError(ValueError):
    """User-facing tool failure."""


@dataclass(frozen=True)
class ReadResult:
    """Caller-visible `read` result. Text includes any continuation footer."""

    text: str
    truncated: bool = False
    mime_type: str | None = None
    image: bytes | None = None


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


class _TailBuffer:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._buf = b""
        self.dropped = 0

    def write(self, data: bytes) -> None:
        if not data:
            return
        self._buf += data
        overflow = len(self._buf) - self.limit
        if overflow > 0:
            self.dropped += overflow
            self._buf = self._buf[overflow:]

    @property
    def truncated(self) -> bool:
        return self.dropped > 0

    def text(self) -> str:
        body = self._buf.decode("utf-8", errors="replace")
        if not self.truncated:
            return body
        return f"...[truncated {self.dropped} bytes]\n{body}"


def health(settings: Settings) -> HealthResult:
    return {
        "service": SERVICE_NAME,
        "version": __version__,
        "status": "ok",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace_root": settings.workspace_root,
    }


@contextmanager
def _lock_for(path: Path | str) -> Iterator[None]:
    key = str(path)
    with _path_lock_guard:
        lock, held = _path_locks.get(key, (threading.RLock(), 0))
        _path_locks[key] = (lock, held + 1)
    try:
        with lock:
            yield
    finally:
        with _path_lock_guard:
            current = _path_locks.get(key)
            if current is None:
                return
            same_lock, held = current
            if held <= 1:
                _path_locks.pop(key, None)
            else:
                _path_locks[key] = (same_lock, held - 1)


def active_path_lock_count() -> int:
    with _path_lock_guard:
        return len(_path_locks)


def _looks_binary(raw: bytes) -> bool:
    if not raw:
        return False
    if b"\x00" in raw:
        return True
    control = sum(1 for b in raw if b < 9 or (13 < b < 32) or b == 127)
    return (control / len(raw)) > 0.30


def _strip_bom(text: str) -> tuple[str, str]:
    if text.startswith("\ufeff"):
        return "\ufeff", text[1:]
    return "", text


def _detect_line_ending(content: str) -> str:
    crlf_at = content.find("\r\n")
    lf_at = content.find("\n")
    if lf_at < 0:
        return "\n"
    if crlf_at < 0:
        return "\n"
    return "\r\n" if crlf_at < lf_at else "\n"


def _normalize_to_lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _restore_line_endings(text: str, ending: str) -> str:
    if ending == "\r\n":
        return text.replace("\n", "\r\n")
    return text


def _apply_independent_edits(content: str, pairs: list[tuple[str, str]], *, path: str) -> str:
    """Apply Pi-style independent patches against LF-normalized ``content``."""
    total = len(pairs)
    normalized: list[tuple[str, str]] = [
        (_normalize_to_lf(old), _normalize_to_lf(new)) for old, new in pairs
    ]
    matches: list[tuple[int, int, int, str]] = []
    for index, (old, new) in enumerate(normalized):
        if old == "":
            if total == 1:
                raise ToolError(f"oldText must not be empty in {path}.")
            raise ToolError(f"edits[{index}].oldText must not be empty in {path}.")
        count = content.count(old)
        if count == 0:
            if total == 1:
                raise ToolError(
                    f"Could not find the exact text in {path}. "
                    "The old text must match exactly including all whitespace and newlines."
                )
            raise ToolError(
                f"Could not find edits[{index}] in {path}. "
                "The oldText must match exactly including all whitespace and newlines."
            )
        if count > 1:
            if total == 1:
                raise ToolError(
                    f"Found {count} occurrences of the text in {path}. "
                    "The text must be unique. Please provide more context to make it unique."
                )
            raise ToolError(
                f"Found {count} occurrences of edits[{index}] in {path}. "
                "Each oldText must be unique. Please provide more context to make it unique."
            )
        start = content.index(old)
        matches.append((start, start + len(old), index, new))
    matches.sort(key=lambda item: item[0])
    for previous, current in zip(matches, matches[1:]):
        if previous[1] > current[0]:
            raise ToolError(
                f"edits[{previous[2]}] and edits[{current[2]}] overlap in {path}. "
                "Merge them into one edit or target disjoint regions."
            )
    result = content
    for start, end, _index, new in sorted(matches, key=lambda item: item[0], reverse=True):
        result = result[:start] + new + result[end:]
    if result == content:
        if total == 1:
            raise ToolError(
                f"No changes made to {path}. The replacement produced identical content. "
                "This might indicate an issue with special characters or the text not existing as expected."
            )
        raise ToolError(f"No changes made to {path}. The replacements produced identical content.")
    return result


def _split_lines_for_counting(content: str) -> list[str]:
    if content == "":
        return []
    lines = content.split("\n")
    if content.endswith("\n"):
        lines.pop()
    return lines


def _truncate_head(
    content: str,
    *,
    max_lines: int = _DEFAULT_READ_MAX_LINES,
    max_bytes: int = _DEFAULT_READ_MAX_BYTES,
) -> dict[str, Any]:
    total_bytes = len(content.encode("utf-8"))
    lines = _split_lines_for_counting(content)
    total_lines = len(lines)
    if total_lines <= max_lines and total_bytes <= max_bytes:
        return {
            "content": content,
            "truncated": False,
            "truncated_by": None,
            "output_lines": total_lines,
            "first_line_exceeds": False,
        }
    first_line_bytes = len(lines[0].encode("utf-8")) if lines else 0
    if lines and first_line_bytes > max_bytes:
        return {
            "content": "",
            "truncated": True,
            "truncated_by": "bytes",
            "output_lines": 0,
            "first_line_exceeds": True,
        }
    output_lines: list[str] = []
    output_bytes = 0
    truncated_by = "lines"
    for index, line in enumerate(lines):
        if index >= max_lines:
            truncated_by = "lines"
            break
        line_bytes = len(line.encode("utf-8")) + (1 if index > 0 else 0)
        if output_bytes + line_bytes > max_bytes:
            truncated_by = "bytes"
            break
        output_lines.append(line)
        output_bytes += line_bytes
    else:
        if len(output_lines) >= max_lines:
            truncated_by = "lines"
    if len(output_lines) >= max_lines and output_bytes <= max_bytes:
        truncated_by = "lines"
    return {
        "content": "\n".join(output_lines),
        "truncated": True,
        "truncated_by": truncated_by,
        "output_lines": len(output_lines),
        "first_line_exceeds": False,
    }


def _detect_image_mime(raw: bytes) -> str | None:
    if len(raw) >= 3 and raw.startswith(b"\xff\xd8\xff"):
        if len(raw) > 3 and raw[3] == 0xF7:
            return None
        return "image/jpeg"
    if raw.startswith(_PNG_SIGNATURE):
        return "image/png"
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(raw) >= 12 and raw.startswith(b"RIFF") and raw[8:12] == b"WEBP":
        return "image/webp"
    if raw.startswith(b"BM") and len(raw) >= 26:
        return "image/bmp"
    return None


def _read_fd(fd: int, size: int) -> bytes:
    if size <= 0:
        return b""
    remaining = size
    chunks: list[bytes] = []
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1024 * 1024))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_file(
    settings: Settings,
    path: str,
    *,
    offset: int | None = None,
    limit: int | None = None,
) -> ReadResult:
    if offset is not None and offset < 1:
        raise ToolError("offset must be >= 1")
    if limit is not None and limit < 1:
        raise ToolError("limit must be >= 1")

    rel = relative_under_root(settings.workspace_root, path)
    with _lock_for(rel):
        try:
            fd = open_workspace_file(settings.workspace_root, path)
        except FileNotFoundError:
            raise ToolError(f"file not found: {path}") from None
        except PathEscapeError:
            raise
        except OSError as exc:
            raise ToolError(f"cannot read {path}: {exc.strerror}") from exc
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise ToolError(f"path is a directory; use bash (e.g. ls) instead: {path}")
            if not stat.S_ISREG(st.st_mode):
                raise ToolError(f"not a regular file: {path}")
            if st.st_size > _MAX_READ_BYTES:
                raise ToolError(f"file exceeds {_MAX_READ_BYTES} byte read limit: {path}")
            raw = _read_fd(fd, st.st_size)
        finally:
            os.close(fd)
        mime = _detect_image_mime(raw)
        if mime is not None:
            return ReadResult(text=f"Read image file [{mime}]", mime_type=mime, image=raw)
        if _looks_binary(raw):
            raise ToolError(f"refusing to read binary or nul-heavy file: {path}")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ToolError(f"file is not valid UTF-8 text: {path}") from exc

        all_lines = text.split("\n")
        total_file_lines = len(all_lines)
        start_line = 0 if offset is None else offset - 1
        start_display = start_line + 1
        if start_line >= total_file_lines:
            raise ToolError(
                f"Offset {offset} is beyond end of file ({total_file_lines} lines total)"
            )

        user_limited_lines: int | None = None
        if limit is not None:
            end_line = min(start_line + limit, total_file_lines)
            selected = "\n".join(all_lines[start_line:end_line])
            user_limited_lines = end_line - start_line
        else:
            selected = "\n".join(all_lines[start_line:])

        truncation = _truncate_head(selected)
        if truncation["first_line_exceeds"]:
            first_size = len(all_lines[start_line].encode("utf-8"))
            return ReadResult(
                text=(
                    f"[Line {start_display} is {first_size} bytes, exceeds the "
                    f"{_DEFAULT_READ_MAX_BYTES}-byte read limit. "
                    "Use a byte-range reader if you need part of this line.]"
                ),
                truncated=True,
            )
        if truncation["truncated"]:
            end_display = start_display + truncation["output_lines"] - 1
            next_offset = end_display + 1
            output = truncation["content"]
            if truncation["truncated_by"] == "lines":
                output += (
                    f"\n\n[Showing lines {start_display}-{end_display} of {total_file_lines}. "
                    f"Use offset={next_offset} to continue.]"
                )
            else:
                output += (
                    f"\n\n[Showing lines {start_display}-{end_display} of {total_file_lines} "
                    f"({_DEFAULT_READ_MAX_BYTES}-byte limit). "
                    f"Use offset={next_offset} to continue.]"
                )
            return ReadResult(text=output, truncated=True)
        if user_limited_lines is not None and start_line + user_limited_lines < total_file_lines:
            remaining = total_file_lines - (start_line + user_limited_lines)
            next_offset = start_line + user_limited_lines + 1
            return ReadResult(
                text=(
                    f"{truncation['content']}\n\n"
                    f"[{remaining} more lines in file. Use offset={next_offset} to continue.]"
                ),
            )
        return ReadResult(text=truncation["content"])


def write_file(settings: Settings, path: str, content: str) -> str:
    if "\x00" in content:
        raise ToolError("refusing to write NUL bytes")
    if len(content) > _MAX_WRITE_CHARS:
        raise ToolError(f"content exceeds {_MAX_WRITE_CHARS} character write limit")
    rel = relative_under_root(settings.workspace_root, path)
    if rel in {".", ""}:
        raise ToolError("cannot write the workspace root itself")
    data = content.encode("utf-8")
    with _lock_for(rel):
        try:
            write_workspace_bytes(settings.workspace_root, path, data)
        except FileNotFoundError:
            raise ToolError(f"file not found: {path}") from None
        except IsADirectoryError:
            raise ToolError(f"path is a directory; use bash (e.g. ls) instead: {path}") from None
        except NotADirectoryError:
            raise ToolError(f"parent path is not a directory: {path}") from None
        except NotRegularFileError:
            raise ToolError(f"not a regular file: {path}") from None
        except PathEscapeError:
            raise
        except OSError as exc:
            raise ToolError(f"cannot write {path}: {exc.strerror}") from exc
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
        normalized.append((old, new))
    return normalized


def edit_file(settings: Settings, path: str, edits: list[dict[str, Any]]) -> str:
    pairs = _normalize_edits(edits)
    if not pairs:
        raise ToolError("Edit tool input is invalid. edits must contain at least one replacement.")
    rel = relative_under_root(settings.workspace_root, path)
    if rel in {".", ""}:
        raise ToolError("cannot edit the workspace root itself")
    with _lock_for(rel):
        try:
            fd = open_workspace_file(settings.workspace_root, path)
        except FileNotFoundError:
            raise ToolError(f"file not found: {path}") from None
        except PathEscapeError:
            raise
        except OSError as exc:
            raise ToolError(f"cannot edit {path}: {exc.strerror}") from exc
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise ToolError(f"path is a directory; use bash (e.g. ls) instead: {path}")
            if not stat.S_ISREG(st.st_mode):
                raise ToolError(f"not a regular file: {path}")
            if st.st_size > _MAX_READ_BYTES:
                raise ToolError(f"file exceeds {_MAX_READ_BYTES} byte read limit: {path}")
            raw = _read_fd(fd, st.st_size)
        finally:
            os.close(fd)
        if _looks_binary(raw):
            raise ToolError(f"refusing to edit binary or nul-heavy file: {path}")
        try:
            original = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ToolError(f"file is not valid UTF-8 text: {path}") from exc

        bom, body = _strip_bom(original)
        ending = _detect_line_ending(body)
        normalized = _normalize_to_lf(body)
        updated = _apply_independent_edits(normalized, pairs, path=path)
        final = bom + _restore_line_endings(updated, ending)
        write_workspace_bytes(settings.workspace_root, path, final.encode("utf-8"))
    return f"Successfully replaced {len(pairs)} block(s) in {path}."


def _validate_timeout_ms(timeout_ms: int) -> float:
    if timeout_ms <= 0:
        raise ToolError("timeout_ms must be > 0")
    if timeout_ms > _MAX_BASH_TIMEOUT_SECONDS * 1000:
        raise ToolError(f"timeout_ms must be <= {_MAX_BASH_TIMEOUT_SECONDS * 1000}")
    return timeout_ms / 1000.0


async def _pump(stream: asyncio.StreamReader | None, buf: _TailBuffer) -> None:
    if stream is None:
        return
    while True:
        chunk = await stream.read(_STREAM_CHUNK)
        if not chunk:
            return
        buf.write(chunk)


async def bash_async(
    settings: Settings,
    command: str,
    *,
    timeout_ms: int = _DEFAULT_BASH_TIMEOUT_MS,
) -> BashResult:
    if not isinstance(command, str) or not command.strip():
        raise ToolError("command must be a non-empty string")
    wait_seconds = _validate_timeout_ms(timeout_ms)
    root = workspace_root_path(settings.workspace_root)
    root.mkdir(parents=True, exist_ok=True)
    out_buf = _TailBuffer(_MAX_BASH_OUTPUT_BYTES)
    err_buf = _TailBuffer(_MAX_BASH_OUTPUT_BYTES)
    try:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            command,
            cwd=str(root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=bash_subprocess_env(root),
            start_new_session=True,
            preexec_fn=bash_preexec(str(root)),
        )
    except OSError as exc:
        raise ToolError(f"bash sandbox failed: {exc}") from exc

    out_task = asyncio.create_task(_pump(proc.stdout, out_buf))
    err_task = asyncio.create_task(_pump(proc.stderr, err_buf))
    timed_out = False
    try:
        await asyncio.wait_for(proc.wait(), timeout=wait_seconds)
    except asyncio.TimeoutError:
        timed_out = True
        if proc.pid is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            pass
    try:
        await asyncio.wait_for(asyncio.gather(out_task, err_task), timeout=1.0)
    except asyncio.TimeoutError:
        out_task.cancel()
        err_task.cancel()

    stderr_text = err_buf.text()
    if timed_out:
        suffix = f"\ncommand timed out after {timeout_ms}ms"
        stderr_text = (stderr_text + suffix) if stderr_text else suffix.lstrip("\n")
    return {
        "exit_code": None if timed_out else proc.returncode,
        "stdout": out_buf.text(),
        "stderr": stderr_text,
        "timed_out": timed_out,
        "truncated": out_buf.truncated or err_buf.truncated,
    }


def bash(
    settings: Settings,
    command: str,
    *,
    timeout_ms: int = _DEFAULT_BASH_TIMEOUT_MS,
) -> BashResult:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(bash_async(settings, command, timeout_ms=timeout_ms))
    raise ToolError("bash() cannot be used from a running event loop; use bash_async")
