"""Strict settings for the mcp-pi Streamable HTTP server."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

SERVICE_NAME: Final[str] = "mcp-pi"
DEFAULT_HOST: Final[str] = "127.0.0.1"
DEFAULT_PORT: Final[int] = 8765
DEFAULT_PATH: Final[str] = "/mcp"
DEFAULT_WORKSPACE_ROOT: Final[str] = "/workspaces"
_ALLOWED_BIND_HOSTS: Final[frozenset[str]] = frozenset(
    {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"}
)
_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})


class SettingsError(ValueError):
    """Raised when configuration would weaken a required boundary."""


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    path: str
    workspace_root: str
    public_host: str | None = None
    public_origin: str | None = None


def _require_bind_host(host: str, *, field: str) -> str:
    if host not in _ALLOWED_BIND_HOSTS:
        raise SettingsError(
            f"{field} must be loopback or an all-interfaces bind "
            f"(allowed: {', '.join(sorted(_ALLOWED_BIND_HOSTS))})"
        )
    return host


def _require_absolute_workspace(root: str, *, field: str) -> str:
    path = Path(root)
    if not path.is_absolute():
        raise SettingsError(f"{field} must be an absolute path")
    return str(path)


def _public_transport(raw_env: dict[str, str]) -> tuple[str | None, str | None]:
    host = raw_env.get("MCP_PI_PUBLIC_HOST") or None
    origin = raw_env.get("MCP_PI_PUBLIC_ORIGIN") or None
    if (host is None) != (origin is None):
        raise SettingsError("MCP_PI_PUBLIC_HOST and MCP_PI_PUBLIC_ORIGIN must be set together")
    if host is None:
        return None, None
    if any(ch in host for ch in "/:@?#") or host.strip() != host or not host:
        raise SettingsError("MCP_PI_PUBLIC_HOST must be a bare hostname")
    parts = urlsplit(origin)
    if parts.scheme != "https" or parts.hostname != host or parts.username or parts.password:
        raise SettingsError("MCP_PI_PUBLIC_ORIGIN must be https://<MCP_PI_PUBLIC_HOST>")
    if parts.port not in (None, 443) or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise SettingsError(
            "MCP_PI_PUBLIC_ORIGIN must be an HTTPS origin without path, query, or fragment"
        )
    return host, origin.rstrip("/")


def load_settings(*, env: dict[str, str] | None = None) -> Settings:
    raw_env = dict(os.environ if env is None else env)
    host = _require_bind_host(raw_env.get("MCP_PI_HOST", DEFAULT_HOST), field="MCP_PI_HOST")
    try:
        port = int(raw_env.get("MCP_PI_PORT", str(DEFAULT_PORT)))
    except ValueError:
        raise SettingsError("MCP_PI_PORT must be an integer") from None
    if not 1 <= port <= 65535:
        raise SettingsError("MCP_PI_PORT is out of range")

    path = raw_env.get("MCP_PI_PATH", DEFAULT_PATH)
    if not path.startswith("/") or (path.endswith("/") and path != "/") or "?" in path or "#" in path:
        raise SettingsError(
            "MCP_PI_PATH must be an absolute path without trailing slash, query, or fragment"
        )

    workspace_root = _require_absolute_workspace(
        raw_env.get("MCP_PI_WORKSPACE_ROOT", DEFAULT_WORKSPACE_ROOT),
        field="MCP_PI_WORKSPACE_ROOT",
    )
    public_host, public_origin = _public_transport(raw_env)
    return Settings(host, port, path, workspace_root, public_host, public_origin)


def is_loopback_bind(host: str) -> bool:
    return host in _LOOPBACK_HOSTS
