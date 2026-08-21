"""Interface tests for the `bash` tool (Pi-aligned).

Caller-visible contract: optional timeout in seconds, merged stdout+stderr,
tail truncation (2000 lines / 50KB) with a full-output temp file, `(no output)`
on empty success, and tool errors for non-zero exit and timeout.
"""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from mcp_pi.server import build_server
from mcp_pi.settings import Settings
from mcp_pi.tools import ToolError, bash, bash_async


def _cfg(tmp_path: Path) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8765,
        path="/mcp",
        workspace_root=str(tmp_path),
    )


def _mcp_headers() -> dict[str, str]:
    return {
        "Host": "127.0.0.1:8765",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }


def _full_output_path(text: str, root: Path) -> Path:
    marker = "Full output: "
    assert marker in text
    name = text.rsplit(marker, 1)[1].removesuffix("]")
    path = root / name
    assert path.is_file(), name
    return path


def test_bash_returns_stdout_text(tmp_path: Path) -> None:
    result = bash(_cfg(tmp_path), "echo hello-world")
    assert result == "hello-world\n"


def test_bash_empty_success_is_no_output(tmp_path: Path) -> None:
    assert bash(_cfg(tmp_path), "true") == "(no output)"


def test_bash_merges_stdout_and_stderr(tmp_path: Path) -> None:
    result = bash(_cfg(tmp_path), "echo stdout-marker; echo stderr-marker >&2")
    assert "stdout-marker" in result
    assert "stderr-marker" in result
    assert "stderr" not in result or "stderr-marker" in result
    assert not result.strip().startswith("{")


def test_bash_nonzero_exit_is_tool_error(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match=r"Command exited with code 7") as exc:
        bash(_cfg(tmp_path), "echo went-wrong; exit 7")
    message = str(exc.value)
    assert "went-wrong" in message
    assert "\n\nCommand exited with code 7" in message


def test_bash_timeout_is_seconds_and_tool_error(tmp_path: Path) -> None:
    started = time.perf_counter()
    with pytest.raises(ToolError, match=r"Command timed out after 0\.2 seconds"):
        bash(_cfg(tmp_path), "sleep 5", timeout=0.2)
    assert time.perf_counter() - started < 2.5


def test_bash_timeout_includes_partial_output(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match=r"Command timed out after 1 seconds") as exc:
        bash(_cfg(tmp_path), "echo before-sleep; sleep 5", timeout=1)
    assert "before-sleep" in str(exc.value)


def test_bash_rejects_invalid_timeout(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="Invalid timeout"):
        bash(_cfg(tmp_path), "true", timeout=0)
    with pytest.raises(ToolError, match="Invalid timeout"):
        bash(_cfg(tmp_path), "true", timeout=-1)
    with pytest.raises(ToolError, match="maximum is 600"):
        bash(_cfg(tmp_path), "true", timeout=601)


def test_bash_decodes_invalid_utf8(tmp_path: Path) -> None:
    result = bash(_cfg(tmp_path), r"printf '\xff'")
    assert result
    assert "(no output)" not in result


def test_bash_strips_control_chars_like_pi(tmp_path: Path) -> None:
    result = bash(_cfg(tmp_path), r"printf 'a\x01b\r\nc'")
    assert result == "ab\nc"


def test_bash_truncates_giant_line_and_saves_full_output(tmp_path: Path) -> None:
    result = bash(
        _cfg(tmp_path),
        "python3 -c 'import sys; sys.stdout.write(\"x\" * 80000)'",
    )
    assert result.startswith("x")
    assert "...[truncated" not in result
    assert "[Showing last 50.0KB of line 1 (line is 78.1KB). Full output:" in result
    full = _full_output_path(result, tmp_path)
    assert full.read_text(encoding="utf-8") == "x" * 80000
    body = result.split("\n\n[", 1)[0]
    assert body == "x" * (50 * 1024)
    assert body.endswith("x" * 50)


def test_bash_truncates_last_2000_lines(tmp_path: Path) -> None:
    result = bash(
        _cfg(tmp_path),
        "python3 -c 'print(\"\\n\".join(\"x\" for _ in range(2001)))'",
    )
    assert "[Showing lines 2-2001 of 2001. Full output:" in result
    assert "50.0KB limit" not in result
    full = _full_output_path(result, tmp_path)
    lines = full.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2001
    body = result.split("\n\n[", 1)[0]
    assert body.splitlines() == ["x"] * 2000


def test_bash_truncates_by_bytes_with_complete_lines(tmp_path: Path) -> None:
    result = bash(
        _cfg(tmp_path),
        "python3 -c 'print(\"\\n\".join(\"x\" * 600 for _ in range(100)))'",
    )
    assert "[Showing lines 16-100 of 100 (50.0KB limit). Full output:" in result
    full = _full_output_path(result, tmp_path)
    assert len(full.read_text(encoding="utf-8").splitlines()) == 100
    body = result.split("\n\n[", 1)[0]
    assert body.splitlines() == ["x" * 600] * 85


def test_bash_does_not_leave_temp_file_when_short(tmp_path: Path) -> None:
    bash(_cfg(tmp_path), "echo short")
    leftovers = list(tmp_path.glob("bash-*.log"))
    assert leftovers == []


def test_mcp_bash_schema_uses_timeout_seconds(tmp_path: Path) -> None:
    server = build_server(_cfg(tmp_path))
    listing = server._tool_manager.list_tools()
    items = listing() if callable(listing) else listing
    tool = next(item for item in items if getattr(item, "name", None) == "bash")
    description = getattr(tool, "description", "") or ""
    params = getattr(tool, "parameters", None) or getattr(tool, "inputSchema", None)
    if hasattr(params, "model_json_schema"):
        params = params.model_json_schema()
    blob = json.dumps(params, default=str) if params is not None else ""
    combined = f"{description}\n{blob}"
    assert "Timeout in seconds" in combined
    assert "2000 lines" in description
    assert "50KB" in description
    properties = params.get("properties", {}) if isinstance(params, dict) else {}
    assert "command" in properties
    assert "timeout" in properties
    assert "timeout_ms" in properties
    timeout_ms_blob = json.dumps(properties["timeout_ms"], default=str).lower()
    assert "deprecated" in timeout_ms_blob or "millisecond" in timeout_ms_blob
    required = params.get("required") or []
    assert "command" in required
    assert "timeout" not in required
    assert "timeout_ms" not in required


def test_mcp_bash_success_and_nonzero_is_error(tmp_path: Path) -> None:
    app = build_server(_cfg(tmp_path)).streamable_http_app()
    headers = _mcp_headers()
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
        ok = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "bash", "arguments": {"command": "echo mcp-ok"}},
            },
            headers=headers,
        )
        assert ok.status_code == 200
        ok_body = ok.json()
        assert ok_body["result"].get("isError") is not True
        assert "mcp-ok" in ok_body["result"]["content"][0]["text"]
        failed = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "bash", "arguments": {"command": "exit 7"}},
            },
            headers=headers,
        )
        assert failed.status_code == 200
        failed_body = failed.json()
        assert failed_body["result"].get("isError") is True
        assert "Command exited with code 7" in failed_body["result"]["content"][0]["text"]


@pytest.mark.asyncio
async def test_bash_sleep_does_not_block_event_loop(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    sleeper = asyncio.create_task(bash_async(cfg, "sleep 0.6", timeout=2))
    started = time.perf_counter()
    await asyncio.sleep(0.05)
    assert time.perf_counter() - started < 0.3
    ping = await bash_async(cfg, "echo ping", timeout=2)
    assert ping == "ping\n"
    slept = await sleeper
    assert slept == "(no output)"


def test_bash_timeout_ms_alias_times_out(tmp_path: Path) -> None:
    started = time.perf_counter()
    with pytest.raises(ToolError, match=r"Command timed out after 0\.1 seconds"):
        bash(_cfg(tmp_path), "sleep 0.5; echo connector-timeout-probe", timeout_ms=100)
    assert time.perf_counter() - started < 2.0


def test_bash_timeout_seconds_wins_over_timeout_ms(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match=r"Command timed out after 0\.2 seconds"):
        bash(_cfg(tmp_path), "sleep 5", timeout=0.2, timeout_ms=5000)


def test_mcp_bash_timeout_ms_is_not_ignored(tmp_path: Path) -> None:
    app = build_server(_cfg(tmp_path)).streamable_http_app()
    headers = _mcp_headers()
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
                    "name": "bash",
                    "arguments": {
                        "command": "sleep 0.5; echo connector-timeout-probe",
                        "timeout_ms": 100,
                    },
                },
            },
            headers=headers,
        )
        assert called.status_code == 200
        body = called.json()
        assert body["result"].get("isError") is True
        text = body["result"]["content"][0]["text"]
        assert "connector-timeout-probe" not in text
        assert "Command timed out after 0.1 seconds" in text


@pytest.mark.asyncio
async def test_bash_cancel_kills_process_group(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    marker = tmp_path / "alive"
    task = asyncio.create_task(
        bash_async(cfg, f"sleep 0.6; printf alive > {marker.name}")
    )
    await asyncio.sleep(0.08)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.7)
    assert not marker.exists()
