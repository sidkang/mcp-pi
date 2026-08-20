from __future__ import annotations

import re
from pathlib import Path

import pytest

from mcp_pi.paths import PathEscapeError, resolve_workspace_path
from mcp_pi.settings import Settings
from mcp_pi.tools import ToolError, bash, edit_file, health, read_file, write_file


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8765,
        path="/mcp",
        workspace_root=str(tmp_path),
    )


def test_health_payload(tmp_path: Path):
    result = health(_settings(tmp_path))
    assert result["service"] == "mcp-pi"
    assert result["status"] == "ok"
    assert result["workspace_root"] == str(tmp_path)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", result["timestamp_utc"])


def test_path_confinement_rejects_escape(tmp_path: Path):
    resolve_workspace_path(str(tmp_path), "ok.txt")
    with pytest.raises(PathEscapeError):
        resolve_workspace_path(str(tmp_path), "../outside.txt")
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("nope", encoding="utf-8")
    with pytest.raises(PathEscapeError):
        resolve_workspace_path(str(tmp_path), str(outside))


def test_path_confinement_rejects_symlink_escape(tmp_path: Path):
    outside = tmp_path.parent / "secret.txt"
    outside.write_text("secret", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(outside)
    with pytest.raises(PathEscapeError):
        resolve_workspace_path(str(tmp_path), "link.txt")


def test_read_write_roundtrip(tmp_path: Path):
    cfg = _settings(tmp_path)
    write_file(cfg, "nested/a.txt", "line1\nline2\nline3\n")
    full = read_file(cfg, "nested/a.txt")
    assert "line1\nline2\nline3\n" in full
    sliced = read_file(cfg, "nested/a.txt", offset=1, limit=1)
    assert "lines 2-2 of 3" in sliced
    assert "line2\n" in sliced
    assert "line1" not in sliced
    assert "line3" not in sliced


def test_read_rejects_directory_and_binary(tmp_path: Path):
    cfg = _settings(tmp_path)
    (tmp_path / "dir").mkdir()
    with pytest.raises(ToolError, match="directory"):
        read_file(cfg, "dir")
    binary = tmp_path / "blob.bin"
    binary.write_bytes(b"hello\x00world")
    with pytest.raises(ToolError, match="binary|nul"):
        read_file(cfg, "blob.bin")


def test_edit_unique_match_success(tmp_path: Path):
    cfg = _settings(tmp_path)
    write_file(cfg, "f.txt", "alpha beta alpha\n")
    # first alpha appears twice — should fail uniqueness
    with pytest.raises(ToolError, match="2 times|unique"):
        edit_file(cfg, "f.txt", [{"oldText": "alpha", "newText": "ALPHA"}])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "alpha beta alpha\n"

    edit_file(cfg, "f.txt", [{"oldText": "beta", "newText": "BETA"}])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "alpha BETA alpha\n"


def test_edit_zero_matches_leaves_file(tmp_path: Path):
    cfg = _settings(tmp_path)
    write_file(cfg, "f.txt", "hello\n")
    with pytest.raises(ToolError, match="0 times"):
        edit_file(cfg, "f.txt", [{"old_text": "missing", "new_text": "x"}])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "hello\n"


def test_edit_partial_failure_does_not_corrupt(tmp_path: Path):
    cfg = _settings(tmp_path)
    original = "one\ntwo\none\n"
    write_file(cfg, "f.txt", original)
    with pytest.raises(ToolError):
        edit_file(
            cfg,
            "f.txt",
            [
                {"oldText": "two", "newText": "TWO"},
                {"oldText": "one", "newText": "ONE"},  # matches twice after first edit still in memory
            ],
        )
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == original


def test_edit_empty_old_text_rejected(tmp_path: Path):
    cfg = _settings(tmp_path)
    write_file(cfg, "f.txt", "x")
    with pytest.raises(ToolError, match="empty"):
        edit_file(cfg, "f.txt", [{"oldText": "", "newText": "y"}])


def test_bash_hello_world(tmp_path: Path):
    cfg = _settings(tmp_path)
    result = bash(cfg, "echo hello-world")
    assert result["exit_code"] == 0
    assert "hello-world" in result["stdout"]
    assert result["timed_out"] is False


def test_bash_timeout(tmp_path: Path):
    cfg = _settings(tmp_path)
    result = bash(cfg, "sleep 5", timeout_ms=200)
    assert result["timed_out"] is True
    assert result["exit_code"] is None
    assert "timed out" in result["stderr"]


def test_bash_does_not_inherit_owner_password(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD", "test-owner-password-ok")
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD_FILE", "/tmp/should-not-leak")
    result = bash(_settings(tmp_path), "printenv")
    assert result["exit_code"] == 0
    assert "test-owner-password-ok" not in result["stdout"]
    assert "MCP_PI_OAUTH_OWNER_PASSWORD" not in result["stdout"]
