"""Interface tests for the `read` tool (Pi-aligned).

These tests pin caller-visible behavior: arguments, returned text, errors,
and MCP schema. They do not assert internal helpers.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from mcp_pi.server import build_server
from mcp_pi.settings import Settings
from mcp_pi.tools import ToolError, read_file, write_file

# 1x1 PNG, valid IHDR, sniffed as image/png.
_MIN_PNG = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
    b"\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

_MAX_LINES = 2000
_MAX_BYTES = 50 * 1024


def _cfg(tmp_path: Path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8765,
        path="/mcp",
        workspace_root=str(tmp_path),
    )


def _text(tmp_path: Path, path: str, **kwargs) -> str:
    result = read_file(_cfg(tmp_path), path, **kwargs)
    assert result.image is None
    return result.text


def test_read_returns_raw_file_bytes_as_utf8_without_header(tmp_path: Path) -> None:
    write_file(_cfg(tmp_path), "a.txt", "hello\nworld\n")
    result = read_file(_cfg(tmp_path), "a.txt")
    assert result.text == "hello\nworld\n"
    assert result.truncated is False
    assert not result.text.startswith("#")


def test_read_offset_is_one_indexed(tmp_path: Path) -> None:
    write_file(_cfg(tmp_path), "a.txt", "line1\nline2\nline3\n")
    first = _text(tmp_path, "a.txt", offset=1, limit=1).split("\n\n[")[0]
    second = _text(tmp_path, "a.txt", offset=2, limit=1).split("\n\n[")[0]
    assert first == "line1"
    assert second == "line2"
    assert "line1" not in second


def test_read_offset_zero_or_negative_is_rejected_before_io(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="offset"):
        read_file(_cfg(tmp_path), "missing.txt", offset=0)
    with pytest.raises(ToolError, match="offset"):
        read_file(_cfg(tmp_path), "missing.txt", offset=-1)


def test_read_offset_beyond_eof_is_an_error(tmp_path: Path) -> None:
    write_file(_cfg(tmp_path), "one.txt", "only\n")
    with pytest.raises(ToolError, match=r"beyond end of file \(2 lines total\)"):
        read_file(_cfg(tmp_path), "one.txt", offset=100)


def test_read_empty_file_returns_empty_string(tmp_path: Path) -> None:
    (tmp_path / "empty.txt").write_bytes(b"")
    result = read_file(_cfg(tmp_path), "empty.txt")
    assert result.text == ""
    assert result.truncated is False


def test_read_empty_file_offset_one_is_empty(tmp_path: Path) -> None:
    (tmp_path / "empty.txt").write_bytes(b"")
    assert _text(tmp_path, "empty.txt", offset=1) == ""


def test_read_empty_file_offset_two_is_beyond_eof(tmp_path: Path) -> None:
    (tmp_path / "empty.txt").write_bytes(b"")
    with pytest.raises(ToolError, match="beyond end of file"):
        read_file(_cfg(tmp_path), "empty.txt", offset=2)


def test_read_user_limit_appends_continuation_not_a_header(tmp_path: Path) -> None:
    write_file(_cfg(tmp_path), "a.txt", "line1\nline2\nline3\n")
    text = _text(tmp_path, "a.txt", offset=1, limit=1)
    assert text.startswith("line1")
    assert not text.startswith("#")
    assert "Use offset=2 to continue" in text
    assert "more lines in file" in text


def test_read_splits_lines_on_lf_only(tmp_path: Path) -> None:
    (tmp_path / "mixed.txt").write_bytes(b"a\r\nb\x0cc\n")
    text = _text(tmp_path, "mixed.txt", offset=1, limit=1).split("\n\n[")[0]
    assert text == "a\r"
    second = _text(tmp_path, "mixed.txt", offset=2, limit=1).split("\n\n[")[0]
    assert "\x0c" in second
    assert second.startswith("b")


def test_read_preserves_crlf_in_full_file(tmp_path: Path) -> None:
    raw = "a\r\nb\r\n"
    write_file(_cfg(tmp_path), "crlf.txt", raw)
    assert _text(tmp_path, "crlf.txt") == raw


def test_read_default_truncates_at_2000_lines_with_next_offset(tmp_path: Path) -> None:
    body = "".join(f"L{i:04d}\n" for i in range(_MAX_LINES + 1))
    (tmp_path / "long.txt").write_text(body, encoding="utf-8")
    result = read_file(_cfg(tmp_path), "long.txt")
    assert result.truncated is True
    assert result.text.startswith("L0000\n")
    assert "L1999\n" in result.text or result.text.split("\n")[1999].startswith("L1999")
    assert f"L{_MAX_LINES:04d}" not in result.text.split("[")[0]
    assert "Showing lines 1-2000" in result.text
    assert "Use offset=2001 to continue" in result.text
    assert not result.text.startswith("#")


def test_read_default_truncates_at_50kb(tmp_path: Path) -> None:
    line = "x" * 100
    # 600 complete lines ≈ 60KB > 50KB.
    body = "\n".join([line] * 600)
    (tmp_path / "wide.txt").write_text(body, encoding="utf-8")
    result = read_file(_cfg(tmp_path), "wide.txt")
    assert result.truncated is True
    assert result.text.startswith("x" * 100)
    assert "50.0KB limit" in result.text
    assert "Use offset=" in result.text
    shown = result.text.split("\n\n[")[0]
    assert len(shown.encode("utf-8")) <= _MAX_BYTES


def test_read_first_line_over_50kb_explains_bash_fallback(tmp_path: Path) -> None:
    (tmp_path / "huge-line.txt").write_text("y" * (_MAX_BYTES + 1024), encoding="utf-8")
    result = read_file(_cfg(tmp_path), "huge-line.txt")
    assert result.truncated is True
    assert result.text.startswith("[Line 1 is ")
    assert "exceeds 50.0KB limit" in result.text
    assert "sed -n '1p'" in result.text
    assert "y" * 100 not in result.text


def test_read_rejects_nul_anywhere_in_file(tmp_path: Path) -> None:
    (tmp_path / "late-nul.bin").write_bytes(b"a" * 9000 + b"\x00" + b"b")
    with pytest.raises(ToolError, match="binary|nul"):
        read_file(_cfg(tmp_path), "late-nul.bin")


def test_read_rejects_non_utf8_text(tmp_path: Path) -> None:
    (tmp_path / "latin1.txt").write_bytes(b"caf\xe9")
    with pytest.raises(ToolError, match="UTF-8"):
        read_file(_cfg(tmp_path), "latin1.txt")


def test_read_image_png_is_not_rejected_as_binary(tmp_path: Path) -> None:
    (tmp_path / "dot.png").write_bytes(_MIN_PNG)
    result = read_file(_cfg(tmp_path), "dot.png")
    assert result.image == _MIN_PNG
    assert result.mime_type == "image/png"
    assert "image/png" in result.text


def test_read_jpeg_gif_webp_bmp_magic(tmp_path: Path) -> None:
    samples = {
        "a.jpg": (b"\xff\xd8\xff\xe0" + b"\x00" * 16, "image/jpeg"),
        "a.gif": (b"GIF89a" + b"\x00" * 16, "image/gif"),
        "a.webp": (b"RIFF" + b"\x10\x00\x00\x00" + b"WEBP" + b"\x00" * 8, "image/webp"),
        "a.bmp": (b"BM" + b"\x00" * 32, "image/bmp"),
    }
    for name, (raw, mime) in samples.items():
        (tmp_path / name).write_bytes(raw)
        result = read_file(_cfg(tmp_path), name)
        assert result.mime_type == mime, name
        assert result.image == raw


def test_read_file_over_5mb_is_rejected(tmp_path: Path) -> None:
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * (5 * 1024 * 1024 + 1))
    with pytest.raises(ToolError, match="read limit"):
        read_file(_cfg(tmp_path), "big.txt")


def test_mcp_read_schema_documents_one_based_offset(tmp_path: Path) -> None:
    server = build_server(_cfg(tmp_path))
    listing = server._tool_manager.list_tools()
    items = listing() if callable(listing) else listing
    read = next(item for item in items if getattr(item, "name", None) == "read")
    description = getattr(read, "description", "") or ""
    params = getattr(read, "parameters", None)
    if params is None:
        params = getattr(read, "inputSchema", None)
    if hasattr(params, "model_json_schema"):
        params = params.model_json_schema()
    blob = json.dumps(params, default=str) if params is not None else ""
    combined = f"{description}\n{blob}".lower()
    assert "offset" in combined
    assert "1-index" in combined or "1-based" in combined


def test_mcp_read_call_returns_raw_text(tmp_path: Path) -> None:
    write_file(_cfg(tmp_path), "note.txt", "alpha\n")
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
                "params": {"name": "read", "arguments": {"path": "note.txt"}},
            },
            headers=headers,
        )
        assert called.status_code == 200
        body = called.json()
        assert body["result"].get("isError") is not True
        text = body["result"]["content"][0]["text"]
        assert text == "alpha\n"
        assert not text.startswith("#")
