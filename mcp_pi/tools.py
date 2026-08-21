"""Pi-style filesystem and shell tools implemented directly against workspace_root."""
from __future__ import annotations

import asyncio
import codecs
import math
import os
import signal
import stat
import tempfile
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

_MAX_BASH_TIMEOUT_SECONDS: Final[int] = 600
_MAX_READ_BYTES: Final[int] = 5 * 1024 * 1024
_DEFAULT_READ_MAX_LINES: Final[int] = 2000
_DEFAULT_READ_MAX_BYTES: Final[int] = 50 * 1024
_DEFAULT_BASH_MAX_LINES: Final[int] = 2000
_DEFAULT_BASH_MAX_BYTES: Final[int] = 50 * 1024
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


@dataclass
class _TruncationResult:
    content: str
    truncated: bool
    truncated_by: str | None
    total_lines: int
    total_bytes: int
    output_lines: int
    output_bytes: int
    last_line_partial: bool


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


def _utf8_byte_length(content: str) -> int:
    return len(content.encode("utf-8"))


def _split_lines_for_counting(content: str) -> list[str]:
    if not content:
        return []
    lines = content.split("\n")
    if content.endswith("\n"):
        lines.pop()
    return lines


def _format_size(byte_count: int) -> str:
    if byte_count < 1024:
        return f"{byte_count}B"
    if byte_count < 1024 * 1024:
        return f"{byte_count / 1024:.1f}KB"
    return f"{byte_count / (1024 * 1024):.1f}MB"


def _format_timeout_seconds(timeout: float) -> str:
    if timeout == int(timeout):
        return str(int(timeout))
    return str(timeout)


def _truncate_string_to_bytes_from_end(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    chunk = raw[-max_bytes:]
    index = 0
    while index < len(chunk) and (chunk[index] & 0xC0) == 0x80:
        index += 1
    return chunk[index:].decode("utf-8")


def _trim_to_last_utf8_bytes(text: str, max_bytes: int) -> str:
    return _truncate_string_to_bytes_from_end(text, max_bytes)


def _sanitize_binary_output(text: str) -> str:
    kept: list[str] = []
    for char in text:
        code = ord(char)
        if code in (0x09, 0x0A, 0x0D):
            kept.append(char)
            continue
        if code <= 0x1F:
            continue
        if 0xFFF9 <= code <= 0xFFFB:
            continue
        kept.append(char)
    return "".join(kept)


def _truncate_tail(
    content: str,
    *,
    max_lines: int = _DEFAULT_BASH_MAX_LINES,
    max_bytes: int = _DEFAULT_BASH_MAX_BYTES,
) -> _TruncationResult:
    total_bytes = _utf8_byte_length(content)
    lines = _split_lines_for_counting(content)
    total_lines = len(lines)
    if total_lines <= max_lines and total_bytes <= max_bytes:
        return _TruncationResult(
            content=content,
            truncated=False,
            truncated_by=None,
            total_lines=total_lines,
            total_bytes=total_bytes,
            output_lines=total_lines,
            output_bytes=total_bytes,
            last_line_partial=False,
        )
    output_lines_arr: list[str] = []
    output_bytes_count = 0
    truncated_by = "lines"
    last_line_partial = False
    for index in range(len(lines) - 1, -1, -1):
        if len(output_lines_arr) >= max_lines:
            break
        line = lines[index]
        line_bytes = _utf8_byte_length(line) + (1 if output_lines_arr else 0)
        if output_bytes_count + line_bytes > max_bytes:
            truncated_by = "bytes"
            if not output_lines_arr:
                truncated_line = _truncate_string_to_bytes_from_end(line, max_bytes)
                output_lines_arr.insert(0, truncated_line)
                output_bytes_count = _utf8_byte_length(truncated_line)
                last_line_partial = True
            break
        output_lines_arr.insert(0, line)
        output_bytes_count += line_bytes
    if len(output_lines_arr) >= max_lines and output_bytes_count <= max_bytes:
        truncated_by = "lines"
    output_content = "\n".join(output_lines_arr)
    return _TruncationResult(
        content=output_content,
        truncated=True,
        truncated_by=truncated_by,
        total_lines=total_lines,
        total_bytes=total_bytes,
        output_lines=len(output_lines_arr),
        output_bytes=_utf8_byte_length(output_content),
        last_line_partial=last_line_partial,
    )


def _truncation_footer(
    truncation: _TruncationResult,
    full_output_path: str,
    last_line_bytes: int,
) -> str:
    start_line = truncation.total_lines - truncation.output_lines + 1
    end_line = truncation.total_lines
    if truncation.last_line_partial:
        return (
            f"[Showing last {_format_size(truncation.output_bytes)} of line {end_line} "
            f"(line is {_format_size(last_line_bytes)}). Full output: {full_output_path}]"
        )
    if truncation.truncated_by == "lines":
        return (
            f"[Showing lines {start_line}-{end_line} of {truncation.total_lines}. "
            f"Full output: {full_output_path}]"
        )
    return (
        f"[Showing lines {start_line}-{end_line} of {truncation.total_lines} "
        f"({_format_size(_DEFAULT_BASH_MAX_BYTES)} limit). Full output: {full_output_path}]"
    )


def _append_status(output_text: str, status: str) -> str:
    return f"{output_text}\n\n{status}" if output_text else status


def _validate_timeout_seconds(timeout: float | None) -> float | None:
    if timeout is None:
        return None
    if not math.isfinite(timeout) or timeout <= 0:
        raise ToolError("Invalid timeout: must be a finite number of seconds")
    if timeout > _MAX_BASH_TIMEOUT_SECONDS:
        raise ToolError(f"Invalid timeout: maximum is {_MAX_BASH_TIMEOUT_SECONDS} seconds")
    return timeout


class _BashCapture:
    def __init__(self, root: Path) -> None:
        self._root = root
        self.tail = ""
        self.total_bytes = 0
        self.completed_lines = 0
        self.has_open_line = False
        self.current_line_bytes = 0
        self.full_output_path: Path | None = None
        self._full_fp: Any = None

    def feed(self, text: str) -> None:
        text = _sanitize_binary_output(text).replace("\r", "")
        if not text:
            return
        text_bytes = _utf8_byte_length(text)
        self.total_bytes += text_bytes
        self.completed_lines += text.count("\n")
        last_nl = text.rfind("\n")
        if last_nl >= 0:
            trailing = text[last_nl + 1 :]
            self.current_line_bytes = _utf8_byte_length(trailing)
            self.has_open_line = bool(trailing)
        else:
            self.current_line_bytes += text_bytes
            self.has_open_line = True
        self.tail += text
        over = (
            self.total_bytes > _DEFAULT_BASH_MAX_BYTES
            or (self.completed_lines + int(self.has_open_line)) > _DEFAULT_BASH_MAX_LINES
        )
        if over and self._full_fp is None:
            self._open_full(self.tail)
        elif self._full_fp is not None:
            self._full_fp.write(text)
        self.tail = _trim_to_last_utf8_bytes(self.tail, _DEFAULT_BASH_MAX_BYTES * 2)

    def _open_full(self, initial: str) -> None:
        fd, name = tempfile.mkstemp(prefix="bash-", suffix=".log", dir=str(self._root))
        self.full_output_path = Path(name)
        self._full_fp = os.fdopen(fd, "w", encoding="utf-8")
        self._full_fp.write(initial)

    def close(self) -> None:
        if self._full_fp is not None:
            self._full_fp.close()
            self._full_fp = None

    def finish(self) -> tuple[str, str | None, int]:
        total_lines = self.completed_lines + int(self.has_open_line)
        truncated = (
            total_lines > _DEFAULT_BASH_MAX_LINES or self.total_bytes > _DEFAULT_BASH_MAX_BYTES
        )
        if truncated and self.full_output_path is None:
            self._open_full(self.tail)
        self.close()
        tail_trunc = _truncate_tail(self.tail)
        if not truncated:
            return self.tail, None, self.current_line_bytes
        truncated_by = tail_trunc.truncated_by
        if truncated_by is None:
            truncated_by = "bytes" if self.total_bytes > _DEFAULT_BASH_MAX_BYTES else "lines"
        result = _TruncationResult(
            content=tail_trunc.content,
            truncated=True,
            truncated_by=truncated_by,
            total_lines=total_lines,
            total_bytes=self.total_bytes,
            output_lines=tail_trunc.output_lines,
            output_bytes=tail_trunc.output_bytes,
            last_line_partial=tail_trunc.last_line_partial,
        )
        rel = self.full_output_path.name if self.full_output_path is not None else "bash.log"
        output = result.content
        output = f"{output}\n\n{_truncation_footer(result, rel, self.current_line_bytes)}"
        return output, rel, self.current_line_bytes


async def _pump_bash(stream: asyncio.StreamReader | None, capture: _BashCapture) -> None:
    if stream is None:
        return
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    while True:
        chunk = await stream.read(_STREAM_CHUNK)
        if not chunk:
            capture.feed(decoder.decode(b"", final=True))
            return
        capture.feed(decoder.decode(chunk))


async def bash_async(
    settings: Settings,
    command: str,
    *,
    timeout: float | None = None,
) -> str:
    if not isinstance(command, str):
        raise ToolError("command must be a string")
    wait_seconds = _validate_timeout_seconds(timeout)
    root = workspace_root_path(settings.workspace_root)
    root.mkdir(parents=True, exist_ok=True)
    capture = _BashCapture(root)
    try:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            command,
            cwd=str(root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=bash_subprocess_env(root),
            start_new_session=True,
            preexec_fn=bash_preexec(str(root)),
        )
    except OSError as exc:
        raise ToolError(f"bash sandbox failed: {exc}") from exc

    pump_task = asyncio.create_task(_pump_bash(proc.stdout, capture))
    timed_out = False
    try:
        if wait_seconds is None:
            await proc.wait()
        else:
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
        await asyncio.wait_for(pump_task, timeout=1.0)
    except asyncio.TimeoutError:
        pump_task.cancel()
        try:
            await pump_task
        except asyncio.CancelledError:
            pass
    try:
        output_text, _full_path, _last_line_bytes = capture.finish()
    finally:
        capture.close()
    if timed_out:
        label = _format_timeout_seconds(timeout) if timeout is not None else "unknown"
        raise ToolError(_append_status(output_text, f"Command timed out after {label} seconds"))
    exit_code = proc.returncode
    if exit_code not in (0, None):
        raise ToolError(_append_status(output_text, f"Command exited with code {exit_code}"))
    return output_text or "(no output)"


def bash(
    settings: Settings,
    command: str,
    *,
    timeout: float | None = None,
) -> str:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(bash_async(settings, command, timeout=timeout))
    raise ToolError("bash() cannot be used from a running event loop; use bash_async")
