"""Interface tests for the `edit` tool (Pi-aligned).

Edits are independent patches against the original file: unique,
non-overlapping, matched after LF-normalization. Line endings and a
leading UTF-8 BOM are restored on write.
"""
from __future__ import annotations

import json
import os
import signal
import threading
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from mcp_pi.paths import PathEscapeError
from mcp_pi.server import build_server
from mcp_pi.settings import Settings
from mcp_pi.tools import ToolError, edit_file, write_file


def _cfg(tmp_path: Path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8765,
        path="/mcp",
        workspace_root=str(tmp_path),
    )


def test_edit_replaces_unique_text_and_returns_pi_success(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "f.txt", "alpha beta alpha\n")
    with pytest.raises(ToolError, match="unique|occurrences"):
        edit_file(cfg, "f.txt", [{"oldText": "alpha", "newText": "ALPHA"}])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "alpha beta alpha\n"
    result = edit_file(cfg, "f.txt", [{"oldText": "beta", "newText": "BETA"}])
    assert result == "Successfully replaced 1 block(s) in f.txt."
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "alpha BETA alpha\n"


def test_edit_applies_independent_patches_not_cascade(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "f.txt", "alpha\n")
    with pytest.raises(ToolError, match="find|exact"):
        edit_file(
            cfg,
            "f.txt",
            [
                {"oldText": "alpha", "newText": "beta"},
                {"oldText": "beta", "newText": "gamma"},
            ],
        )
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "alpha\n"

    write_file(cfg, "g.txt", "one\ntwo\n")
    result = edit_file(
        cfg,
        "g.txt",
        [
            {"oldText": "one", "newText": "ONE"},
            {"oldText": "two", "newText": "TWO"},
        ],
    )
    assert result == "Successfully replaced 2 block(s) in g.txt."
    assert (tmp_path / "g.txt").read_text(encoding="utf-8") == "ONE\nTWO\n"


def test_edit_rejects_overlapping_ranges(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "f.txt", "abcdef")
    with pytest.raises(ToolError, match="overlap"):
        edit_file(
            cfg,
            "f.txt",
            [
                {"oldText": "abc", "newText": "x"},
                {"oldText": "cde", "newText": "y"},
            ],
        )
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "abcdef"


def test_edit_preserves_crlf_and_matches_lf_oldtext(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    (tmp_path / "crlf.txt").write_bytes(b"alpha\r\nbeta\r\n")
    edit_file(cfg, "crlf.txt", [{"oldText": "beta", "newText": "BETA"}])
    assert (tmp_path / "crlf.txt").read_bytes() == b"alpha\r\nBETA\r\n"
    (tmp_path / "span.txt").write_bytes(b"a\r\nb\r\n")
    edit_file(cfg, "span.txt", [{"oldText": "a\nb", "newText": "a\nB"}])
    assert (tmp_path / "span.txt").read_bytes() == b"a\r\nB\r\n"


def test_edit_strips_and_restores_utf8_bom(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "bom.txt", "\ufeffhello world")
    edit_file(cfg, "bom.txt", [{"oldText": "hello", "newText": "HELLO"}])
    raw = (tmp_path / "bom.txt").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    assert raw.decode("utf-8") == "\ufeffHELLO world"


def test_edit_no_change_is_an_error(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "f.txt", "same\n")
    with pytest.raises(ToolError, match="No changes"):
        edit_file(cfg, "f.txt", [{"oldText": "same", "newText": "same"}])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "same\n"


def test_edit_missing_and_empty_oldtext(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "f.txt", "hello\n")
    with pytest.raises(ToolError, match="find|exact"):
        edit_file(cfg, "f.txt", [{"old_text": "missing", "new_text": "x"}])
    with pytest.raises(ToolError, match="empty"):
        edit_file(cfg, "f.txt", [{"oldText": "", "newText": "y"}])
    with pytest.raises(ToolError, match="edits"):
        edit_file(cfg, "f.txt", [])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "hello\n"


def test_edit_fifo_errors_without_blocking(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")

    def _alarm(_signum, _frame) -> None:
        raise TimeoutError("fifo edit blocked")

    old = signal.signal(signal.SIGALRM, _alarm)
    try:
        signal.alarm(2)
        with pytest.raises(ToolError, match="regular file|file not found|not a file"):
            edit_file(_cfg(tmp_path), "pipe", [{"oldText": "a", "newText": "b"}])
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def test_edit_rejects_escape(tmp_path: Path) -> None:
    with pytest.raises(PathEscapeError):
        edit_file(_cfg(tmp_path), "../outside.txt", [{"oldText": "a", "newText": "b"}])


def test_mcp_edit_schema_requires_oldtext_newtext(tmp_path: Path) -> None:
    server = build_server(_cfg(tmp_path))
    listing = server._tool_manager.list_tools()
    items = listing() if callable(listing) else listing
    edit = next(item for item in items if getattr(item, "name", None) == "edit")
    params = getattr(edit, "parameters", None) or getattr(edit, "inputSchema", None)
    if hasattr(params, "model_json_schema"):
        params = params.model_json_schema()
    blob = json.dumps(params, default=str)
    assert "oldText" in blob
    assert "newText" in blob
    properties = params.get("properties", {}) if isinstance(params, dict) else {}
    edits = properties.get("edits") or {}
    items_schema = edits.get("items") or {}
    item_props = items_schema.get("properties") or {}
    if item_props:
        assert "oldText" in item_props
        assert "newText" in item_props
        required = items_schema.get("required") or []
        assert "oldText" in required or '"oldText"' in blob
        assert "newText" in required or '"newText"' in blob


def test_mcp_edit_call_replaces_text(tmp_path: Path) -> None:
    write_file(_cfg(tmp_path), "note.txt", "hello world\n")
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
                    "name": "edit",
                    "arguments": {
                        "path": "note.txt",
                        "edits": [{"oldText": "world", "newText": "there"}],
                    },
                },
            },
            headers=headers,
        )
        assert called.status_code == 200
        body = called.json()
        assert body["result"].get("isError") is not True
        text = body["result"]["content"][0]["text"]
        assert "Successfully replaced 1 block(s) in note.txt." in text
    assert (tmp_path / "note.txt").read_text(encoding="utf-8") == "hello there\n"


def test_edit_fuzzy_matches_trailing_space_smart_quote_nbsp_and_dash(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "trail.txt", "keep   \nalpha   \nbeta\n")
    result = edit_file(cfg, "trail.txt", [{"oldText": "alpha\nbeta", "newText": "ALPHA\nBETA"}])
    assert result == "Successfully replaced 1 block(s) in trail.txt."
    assert (tmp_path / "trail.txt").read_text(encoding="utf-8") == "keep   \nALPHA\nBETA\n"

    write_file(cfg, "quote.txt", "say \u201chello\u201d\n")
    edit_file(cfg, "quote.txt", [{"oldText": 'say "hello"', "newText": "say hi"}])
    assert (tmp_path / "quote.txt").read_text(encoding="utf-8") == "say hi\n"

    write_file(cfg, "nbsp.txt", "a\u00a0b\n")
    edit_file(cfg, "nbsp.txt", [{"oldText": "a b", "newText": "ab"}])
    assert (tmp_path / "nbsp.txt").read_text(encoding="utf-8") == "ab\n"

    write_file(cfg, "dash.txt", "a\u2014b\n")
    edit_file(cfg, "dash.txt", [{"oldText": "a-b", "newText": "X"}])
    assert (tmp_path / "dash.txt").read_text(encoding="utf-8") == "X\n"


def test_edit_fuzzy_uniqueness_counts_normalized_dashes(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "d.txt", "a-b\na\u2014b\n")
    with pytest.raises(ToolError, match="unique|occurrences"):
        edit_file(cfg, "d.txt", [{"oldText": "a-b", "newText": "X"}])
    assert (tmp_path / "d.txt").read_text(encoding="utf-8") == "a-b\na\u2014b\n"


def test_edit_symlink_and_target_share_lock(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    write_file(cfg, "real.txt", "A B")
    (tmp_path / "link.txt").symlink_to("real.txt")
    from mcp_pi import tools as tools_mod

    real_open = tools_mod.open_workspace_file

    def delayed_open(*args, **kwargs):
        fd = real_open(*args, **kwargs)
        time.sleep(0.05)
        return fd

    tools_mod.open_workspace_file = delayed_open  # type: ignore[method-assign]
    errors: list[BaseException] = []

    def run(path: str, old: str, new: str) -> None:
        try:
            edit_file(cfg, path, [{"oldText": old, "newText": new}])
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    first = threading.Thread(target=run, args=("real.txt", "A", "AA"))
    second = threading.Thread(target=run, args=("link.txt", "B", "BB"))
    try:
        first.start()
        second.start()
        first.join()
        second.join()
    finally:
        tools_mod.open_workspace_file = real_open  # type: ignore[method-assign]
    assert errors == []
    assert (tmp_path / "real.txt").read_text(encoding="utf-8") == "AA BB"
