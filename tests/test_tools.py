from __future__ import annotations

import asyncio
import os
import re
import threading
import time
from pathlib import Path

import pytest

from mcp_pi.paths import PathEscapeError, resolve_workspace_path
from mcp_pi.settings import Settings, bash_subprocess_env
from mcp_pi.tools import ToolError, bash, bash_async, edit_file, health, read_file, write_file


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
    assert full.text == "line1\nline2\nline3\n"
    sliced = read_file(cfg, "nested/a.txt", offset=2, limit=1)
    assert sliced.text.startswith("line2")
    assert "line1" not in sliced.text.split("\n\n[")[0]
    assert "line3" not in sliced.text.split("\n\n[")[0]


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
    with pytest.raises(ToolError, match="2 times|unique|occurrences"):
        edit_file(cfg, "f.txt", [{"oldText": "alpha", "newText": "ALPHA"}])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "alpha beta alpha\n"

    edit_file(cfg, "f.txt", [{"oldText": "beta", "newText": "BETA"}])
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "alpha BETA alpha\n"


def test_edit_zero_matches_leaves_file(tmp_path: Path):
    cfg = _settings(tmp_path)
    write_file(cfg, "f.txt", "hello\n")
    with pytest.raises(ToolError, match="find|exact"):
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
    assert "/root/.profile" not in (result["stderr"] or "")
    assert "Permission denied" not in (result["stderr"] or "")


def test_bash_timeout(tmp_path: Path):
    cfg = _settings(tmp_path)
    result = bash(cfg, "sleep 5", timeout_ms=200)
    assert result["timed_out"] is True
    assert result["exit_code"] is None
    assert "timed out" in result["stderr"]


def test_bash_does_not_inherit_owner_password(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD", "test-owner-password-ok")
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD_FILE", "/tmp/should-not-leak")
    result = bash(_settings(tmp_path), "printenv")
    assert result["exit_code"] == 0
    assert "test-owner-password-ok" not in result["stdout"]
    assert "MCP_PI_OAUTH_OWNER_PASSWORD" not in result["stdout"]


def test_workspace_writes_keep_process_uid(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    write_file(cfg, "owned.txt", "x\n")
    written = tmp_path / "owned.txt"
    assert written.stat().st_uid == os.getuid()
    assert written.stat().st_gid == os.getgid()
    result = bash(cfg, "touch from-bash.txt && id -u && id -g")
    assert result["exit_code"] == 0
    bash_file = tmp_path / "from-bash.txt"
    assert bash_file.is_file()
    assert bash_file.stat().st_uid == os.getuid()
    assert bash_file.stat().st_gid == os.getgid()
    assert str(os.getuid()) in result["stdout"]


def test_bash_cannot_read_oauth_data_dir(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    # Must not live under /tmp: bash Landlock allows /tmp for mktemp.
    secret_dir = Path.home() / "mcp-pi-oauth-test-data"
    secret_dir.mkdir(exist_ok=True)
    secret = secret_dir / "owner-password"
    secret.write_text("should-not-leak-via-bash", encoding="utf-8")
    secret.chmod(0o600)
    try:
        result = bash(cfg, f"cat {secret}")
        assert "should-not-leak-via-bash" not in (result["stdout"] or "")
        assert "should-not-leak-via-bash" not in (result["stderr"] or "")
        assert result["exit_code"] != 0
    finally:
        secret.unlink(missing_ok=True)
        try:
            secret_dir.rmdir()
        except OSError:
            pass


def test_read_cannot_open_oauth_data_dir(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    secret_dir = Path.home() / "mcp-pi-oauth-test-data"
    secret_dir.mkdir(exist_ok=True)
    secret = secret_dir / "owner-password"
    secret.write_text("should-not-leak-via-read", encoding="utf-8")
    try:
        with pytest.raises(PathEscapeError):
            read_file(cfg, str(secret))
    finally:
        secret.unlink(missing_ok=True)
        try:
            secret_dir.rmdir()
        except OSError:
            pass


def test_read_rejects_fifo(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ToolError, match="regular file"):
        read_file(cfg, "pipe")
    with pytest.raises(ToolError, match="regular file"):
        write_file(cfg, "pipe", "nope")


def test_read_validates_offset_before_io_and_caps_size(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    with pytest.raises(ToolError, match="offset"):
        read_file(cfg, "missing.txt", offset=-1)
    with pytest.raises(ToolError, match="offset"):
        read_file(cfg, "missing.txt", offset=0)
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * (5 * 1024 * 1024 + 1))
    with pytest.raises(ToolError, match="read limit"):
        read_file(cfg, "big.txt")


def test_write_edit_preserve_crlf_and_bom(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    write_file(cfg, "crlf.txt", "alpha\r\nbeta\r\n")
    raw = (tmp_path / "crlf.txt").read_bytes()
    assert raw == b"alpha\r\nbeta\r\n"
    edit_file(cfg, "crlf.txt", [{"oldText": "beta", "newText": "BETA"}])
    assert (tmp_path / "crlf.txt").read_bytes() == b"alpha\r\nBETA\r\n"
    write_file(cfg, "bom.txt", "\ufeffhello")
    assert (tmp_path / "bom.txt").read_bytes().startswith(b"\xef\xbb\xbf")


def test_edit_rejects_overlapping_unique_match(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    write_file(cfg, "aaa.txt", "aaa")
    with pytest.raises(ToolError, match="unique|occurrences"):
        edit_file(cfg, "aaa.txt", [{"oldText": "a", "newText": "z"}])
    assert (tmp_path / "aaa.txt").read_text(encoding="utf-8") == "aaa"
    edit_file(cfg, "aaa.txt", [{"oldText": "aa", "newText": "bb"}])
    assert (tmp_path / "aaa.txt").read_text(encoding="utf-8") == "bba"


def test_concurrent_edits_do_not_clobber(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    write_file(cfg, "f.txt", "A B")
    errors: list[BaseException] = []

    def apply(old: str, new: str) -> None:
        try:
            edit_file(cfg, "f.txt", [{"oldText": old, "newText": new}])
        except BaseException as exc:  # noqa: BLE001 — collect for the parent thread
            errors.append(exc)

    first = threading.Thread(target=apply, args=("A", "AA"))
    second = threading.Thread(target=apply, args=("B", "BB"))
    first.start()
    second.start()
    first.join()
    second.join()
    assert errors == []
    assert (tmp_path / "f.txt").read_text(encoding="utf-8") == "AA BB"


def test_bash_timeout_over_max_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="timeout_ms"):
        bash(_settings(tmp_path), "true", timeout_ms=600_001)


def test_bash_decodes_invalid_utf8(tmp_path: Path) -> None:
    result = bash(_settings(tmp_path), r"printf '\xff'")
    assert result["exit_code"] == 0
    assert result["stdout"]


def test_bash_truncates_tail_and_sets_flag(tmp_path: Path) -> None:
    result = bash(
        _settings(tmp_path),
        "python3 -c 'import sys; sys.stdout.buffer.write(b\"x\" * 80_000)'",
    )
    assert result["exit_code"] == 0
    assert result["truncated"] is True
    assert result["stdout"].startswith("...[truncated")
    assert result["stdout"].endswith("x" * 50)


def test_bash_env_is_allowlisted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "should-not-leak")
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD", "test-owner-password-ok")
    result = bash(_settings(tmp_path), "printenv")
    assert result["exit_code"] == 0
    assert "should-not-leak" not in result["stdout"]
    assert "AWS_SECRET_ACCESS_KEY" not in result["stdout"]
    env = bash_subprocess_env(tmp_path)
    assert env["HOME"] == str(tmp_path.resolve())
    assert env["PWD"] == str(tmp_path.resolve())
    assert "MCP_PI_OAUTH_OWNER_PASSWORD" not in env


def test_bash_sleep_does_not_block_event_loop(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)

    async def inner() -> None:
        sleeper = asyncio.create_task(bash_async(cfg, "sleep 0.6", timeout_ms=2000))
        started = time.perf_counter()
        await asyncio.sleep(0.05)
        assert time.perf_counter() - started < 0.3
        ping = await bash_async(cfg, "echo ping", timeout_ms=2000)
        assert ping["exit_code"] == 0
        assert "ping" in ping["stdout"]
        slept = await sleeper
        assert slept["timed_out"] is False
        assert slept["exit_code"] == 0

    asyncio.run(inner())
