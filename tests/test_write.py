"""Interface tests for the `write` tool (Pi-aligned).

Caller-visible contract: create/overwrite UTF-8 text, create parent dirs,
character count in the result, and workspace confinement that does not
depend on a TOCTOU-prone Path.resolve() + string open.
"""
from __future__ import annotations

import json
import os
import signal
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from mcp_pi.paths import PathEscapeError
from mcp_pi.server import build_server
from mcp_pi.settings import Settings
from mcp_pi.tools import ToolError, read_file, write_file

_MAX_WRITE_CHARS = 5 * 1024 * 1024


def _cfg(tmp_path: Path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8765,
        path="/mcp",
        workspace_root=str(tmp_path),
    )


def test_write_creates_nested_parents_and_overwrites(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    first = write_file(cfg, "nested/dir/a.txt", "hello\n")
    assert first == "wrote 6 characters to nested/dir/a.txt"
    assert (tmp_path / "nested" / "dir" / "a.txt").read_text(encoding="utf-8") == "hello\n"
    second = write_file(cfg, "nested/dir/a.txt", "world")
    assert second == "wrote 5 characters to nested/dir/a.txt"
    assert (tmp_path / "nested" / "dir" / "a.txt").read_bytes() == b"world"


def test_write_empty_file_and_unicode_character_count(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    assert write_file(cfg, "empty.txt", "") == "wrote 0 characters to empty.txt"
    assert (tmp_path / "empty.txt").read_bytes() == b""
    text = "你好🌍"
    result = write_file(cfg, "unicode.txt", text)
    assert result == f"wrote {len(text)} characters to unicode.txt"
    assert "bytes" not in result
    assert read_file(cfg, "unicode.txt").text == text


def test_write_preserves_crlf_and_bom(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "crlf.txt", "alpha\r\nbeta\r\n")
    assert (tmp_path / "crlf.txt").read_bytes() == b"alpha\r\nbeta\r\n"
    write_file(cfg, "bom.txt", "\ufeffhello")
    assert (tmp_path / "bom.txt").read_bytes().startswith(b"\xef\xbb\xbf")


def test_write_allows_in_workspace_dotdot(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    (tmp_path / "nested").mkdir()
    write_file(cfg, "nested/../a.txt", "hello\n")
    assert (tmp_path / "a.txt").read_text(encoding="utf-8") == "hello\n"


def test_write_rejects_workspace_root(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="workspace root"):
        write_file(_cfg(tmp_path), ".", "nope")


def test_write_rejects_escape(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-write-escape.txt"
    with pytest.raises(PathEscapeError):
        write_file(_cfg(tmp_path), "../outside-write-escape.txt", "nope")
    with pytest.raises(PathEscapeError):
        write_file(_cfg(tmp_path), "nested/../../outside-write-escape.txt", "nope")
    assert not outside.exists()


def test_write_rejects_directory(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    with pytest.raises(ToolError, match="directory"):
        write_file(_cfg(tmp_path), "dir", "nope")


def test_write_rejects_when_parent_is_a_file(tmp_path: Path) -> None:
    (tmp_path / "file.txt").write_text("x\n", encoding="utf-8")
    with pytest.raises(ToolError, match="director"):
        write_file(_cfg(tmp_path), "file.txt/child.txt", "nope")


def test_write_rejects_nul_content(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="NUL"):
        write_file(_cfg(tmp_path), "nul.txt", "ok\x00nope")
    assert not (tmp_path / "nul.txt").exists()


def test_write_rejects_over_size_limit(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="write limit"):
        write_file(_cfg(tmp_path), "big.txt", "a" * (_MAX_WRITE_CHARS + 1))
    assert not (tmp_path / "big.txt").exists()


def test_write_fifo_errors_without_blocking(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")

    def _alarm(_signum, _frame) -> None:
        raise TimeoutError("fifo write blocked")

    old = signal.signal(signal.SIGALRM, _alarm)
    try:
        signal.alarm(2)
        with pytest.raises(ToolError, match="regular file"):
            write_file(_cfg(tmp_path), "pipe", "nope")
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def test_write_rejects_parent_dir_symlink_escape(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-write-dir"
    outside.mkdir()
    wrap = tmp_path / "wrap"
    wrap.symlink_to(outside)
    with pytest.raises(PathEscapeError):
        write_file(_cfg(tmp_path), "wrap/secret.txt", "LEAK\n")
    assert not (outside / "secret.txt").exists()


def test_write_rejects_file_symlink_escape(tmp_path: Path) -> None:
    outside = tmp_path.parent / "secret-write.txt"
    outside.write_text("keep\n", encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(outside)
    with pytest.raises(PathEscapeError):
        write_file(_cfg(tmp_path), "link.txt", "LEAK\n")
    assert outside.read_text(encoding="utf-8") == "keep\n"


def test_write_follows_in_workspace_symlink(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "real.txt", "old\n")
    (tmp_path / "link.txt").symlink_to("real.txt")
    write_file(cfg, "link.txt", "new\n")
    assert (tmp_path / "real.txt").read_text(encoding="utf-8") == "new\n"
    assert (tmp_path / "link.txt").is_symlink()


def test_write_parent_fd_is_stable_if_path_is_replaced(tmp_path: Path) -> None:
    from mcp_pi.secure_open import atomic_replace_in_dir, ensure_dir_beneath

    keep = tmp_path / "keep"
    keep.mkdir()
    outside = tmp_path.parent / "outside-write-swap"
    outside.mkdir()
    root_fd = os.open(str(tmp_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        parent_fd = ensure_dir_beneath(root_fd, "keep")
        try:
            keep.rename(tmp_path / "keep.real")
            (tmp_path / "keep").symlink_to(outside)
            atomic_replace_in_dir(parent_fd, "file.txt", b"safe-bytes")
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)
    assert (tmp_path / "keep.real" / "file.txt").read_bytes() == b"safe-bytes"
    assert not (outside / "file.txt").exists()


def test_mcp_write_schema_documents_create_overwrite(tmp_path: Path) -> None:
    server = build_server(_cfg(tmp_path))
    listing = server._tool_manager.list_tools()
    items = listing() if callable(listing) else listing
    write = next(item for item in items if getattr(item, "name", None) == "write")
    description = getattr(write, "description", "") or ""
    params = getattr(write, "parameters", None) or getattr(write, "inputSchema", None)
    if hasattr(params, "model_json_schema"):
        params = params.model_json_schema()
    blob = json.dumps(params, default=str) if params is not None else ""
    combined = f"{description}\n{blob}".lower()
    assert "overwrite" in combined or "creates" in combined
    assert "path" in combined
    assert "content" in combined
    properties = params.get("properties", {}) if isinstance(params, dict) else {}
    assert "path" in properties
    assert "content" in properties


def test_mcp_write_call_creates_file(tmp_path: Path) -> None:
    app = build_server(_cfg(tmp_path)).streamable_http_app()
    headers = {
        "Host": "127.0.0.1:8765",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    with TestClient(app) as client:
        init = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"},
                },
            },
            headers=headers,
        )
        assert init.status_code == 200
        called = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "write",
                    "arguments": {"path": "note.txt", "content": "alpha\n"},
                },
            },
            headers=headers,
        )
        assert called.status_code == 200
        body = called.json()
        assert body["result"].get("isError") is not True
        text = body["result"]["content"][0]["text"]
        assert "wrote 6 characters" in text
    assert (tmp_path / "note.txt").read_text(encoding="utf-8") == "alpha\n"
