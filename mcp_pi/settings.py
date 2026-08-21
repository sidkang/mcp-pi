"""Strict settings for the mcp-pi Streamable HTTP server."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

SERVICE_NAME: Final[str] = "mcp-pi"
DEFAULT_HOST: Final[str] = "127.0.0.1"
DEFAULT_PORT: Final[int] = 8765
DEFAULT_PATH: Final[str] = "/mcp"
DEFAULT_WORKSPACE_ROOT: Final[str] = "/workspace"
_ALLOWED_BIND_HOSTS: Final[frozenset[str]] = frozenset(
    {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"}
)
_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_OAUTH_REDIRECT_HOSTS: Final[tuple[str, ...]] = (
    "chatgpt.com",
    "platform.openai.com",
    "openai.com",
    "chat.openai.com",
    "localhost",
    "127.0.0.1",
)
_PASSWORD_DENYLIST: Final[frozenset[str]] = frozenset(
    {
        "password",
        "passwordpassword",
        "owner",
        "ownerpassword",
        "mcp-pi",
        "mcp_pi",
        "changeme",
        "changemechangeme",
        "secret",
        "secretsecret",
        "admin",
        "adminadmin",
        "1234567890123456",
    }
)
_MIN_OWNER_PASSWORD_LEN: Final[int] = 16
_SECRET_ENV_NAMES: Final[tuple[str, ...]] = (
    "MCP_PI_OAUTH_OWNER_PASSWORD",
    "MCP_PI_OAUTH_OWNER_PASSWORD_FILE",
    "MCP_PI_OAUTH_OWNER_PASSWORD_FILE_UNLINK",
)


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
    oauth_enabled: bool = False
    oauth_redirect_hosts: tuple[str, ...] = DEFAULT_OAUTH_REDIRECT_HOSTS
    # Secret stays off repr / logs; only populated when oauth_enabled.
    oauth_owner_password: str | None = field(default=None, repr=False)

    @property
    def oauth_resource(self) -> str | None:
        if not self.oauth_enabled or not self.public_origin:
            return None
        return f"{self.public_origin.rstrip('/')}{self.path}"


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


def _parse_bool_flag(raw: str | None) -> bool | None:
    if raw is None or raw == "":
        return None
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise SettingsError("MCP_PI_OAUTH_ENABLED must be 0/1 (or true/false)")


def _validate_owner_password(password: str, *, public_host: str | None) -> str:
    cleaned = password.strip()
    if cleaned != password or not cleaned:
        raise SettingsError("MCP_PI_OAUTH_OWNER_PASSWORD must be non-empty without surrounding whitespace")
    if len(cleaned) < _MIN_OWNER_PASSWORD_LEN:
        raise SettingsError(
            f"MCP_PI_OAUTH_OWNER_PASSWORD must be at least {_MIN_OWNER_PASSWORD_LEN} characters"
        )
    lowered = cleaned.lower()
    if lowered in _PASSWORD_DENYLIST:
        raise SettingsError("MCP_PI_OAUTH_OWNER_PASSWORD is too weak (denylist)")
    if public_host and lowered == public_host.lower():
        raise SettingsError("MCP_PI_OAUTH_OWNER_PASSWORD must not equal the public host")
    return cleaned


def _parse_redirect_hosts(raw: str | None) -> tuple[str, ...]:
    if raw is None or raw.strip() == "":
        return DEFAULT_OAUTH_REDIRECT_HOSTS
    hosts: list[str] = []
    for part in raw.split(","):
        host = part.strip().lower()
        if not host:
            continue
        if any(ch in host for ch in "/:@?#") or host.startswith("."):
            raise SettingsError("MCP_PI_OAUTH_REDIRECT_HOSTS entries must be bare host suffixes")
        hosts.append(host)
    if not hosts:
        raise SettingsError("MCP_PI_OAUTH_REDIRECT_HOSTS must list at least one host suffix")
    return tuple(hosts)


def scrub_secret_environ(*, environ: dict[str, str] | None = None) -> None:
    """Drop owner-password material from a process environment mapping."""
    target = os.environ if environ is None else environ
    for key in _SECRET_ENV_NAMES:
        target.pop(key, None)


def subprocess_env() -> dict[str, str]:
    """Environment for the server process after startup: never keep the owner password."""
    env = dict(os.environ)
    scrub_secret_environ(environ=env)
    return env


_BASH_ENV_ALLOW: Final[frozenset[str]] = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "TERM",
        "TZ",
        "USER",
        "LOGNAME",
        "SHELL",
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_RUNTIME_DIR",
        "HOSTNAME",
        "SHLVL",
    }
)


def bash_subprocess_env(workspace_root: Path | str) -> dict[str, str]:
    """Allow-listed environment for Landlock'd bash children.

    Secrets and unrelated process env (including ``MCP_PI_*``) are not copied.
    ``HOME`` / ``PWD`` point at the workspace so profile-less bash stays inside
    a Landlock-writable tree.
    """
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key in _BASH_ENV_ALLOW or key.startswith("LC_"):
            env[key] = value
    root = str(Path(workspace_root).resolve())
    env["HOME"] = root
    env["PWD"] = root
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    env.setdefault("TERM", "xterm")
    return env


def _read_owner_password(raw_env: dict[str, str]) -> str | None:
    file_path = raw_env.get("MCP_PI_OAUTH_OWNER_PASSWORD_FILE") or ""
    if file_path:
        text = Path(file_path).read_text(encoding="utf-8")
        if text.endswith("\n") and "\n" not in text[:-1]:
            text = text[:-1]
        return text
    return raw_env.get("MCP_PI_OAUTH_OWNER_PASSWORD")


def _maybe_unlink_password_file(raw_env: dict[str, str]) -> None:
    flag = (raw_env.get("MCP_PI_OAUTH_OWNER_PASSWORD_FILE_UNLINK") or "").strip().lower()
    if flag not in {"1", "true", "yes", "on"}:
        return
    file_path = raw_env.get("MCP_PI_OAUTH_OWNER_PASSWORD_FILE") or ""
    if not file_path:
        return
    try:
        Path(file_path).unlink()
    except OSError:
        pass


def load_settings(*, env: dict[str, str] | None = None) -> Settings:
    from_process = env is None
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

    oauth_flag = _parse_bool_flag(raw_env.get("MCP_PI_OAUTH_ENABLED"))
    password_raw = _read_owner_password(raw_env)
    redirect_hosts = _parse_redirect_hosts(raw_env.get("MCP_PI_OAUTH_REDIRECT_HOSTS"))

    if public_origin is not None:
        # Public MCP must never be anonymous.
        if oauth_flag is False:
            raise SettingsError(
                "MCP_PI_OAUTH_ENABLED=0 is not allowed when MCP_PI_PUBLIC_ORIGIN is set"
            )
        if not password_raw:
            raise SettingsError(
                "MCP_PI_OAUTH_OWNER_PASSWORD is required when MCP_PI_PUBLIC_ORIGIN is set"
            )
        password = _validate_owner_password(password_raw, public_host=public_host)
        oauth_enabled = True
    elif oauth_flag is True:
        raise SettingsError(
            "MCP_PI_OAUTH_ENABLED=1 requires MCP_PI_PUBLIC_HOST and MCP_PI_PUBLIC_ORIGIN"
        )
    elif password_raw:
        # Password without public origin / explicit enable is a misconfiguration.
        raise SettingsError(
            "MCP_PI_OAUTH_OWNER_PASSWORD requires MCP_PI_PUBLIC_ORIGIN (OAuth issuer must be public HTTPS)"
        )
    else:
        password = None
        oauth_enabled = False

    if not oauth_enabled and not is_loopback_bind(host):
        raise SettingsError(
            "non-loopback MCP_PI_HOST requires OAuth "
            "(set MCP_PI_PUBLIC_ORIGIN and MCP_PI_OAUTH_OWNER_PASSWORD)"
        )

    if from_process:
        _maybe_unlink_password_file(raw_env)
        scrub_secret_environ()

    return Settings(
        host,
        port,
        path,
        workspace_root,
        public_host,
        public_origin,
        oauth_enabled,
        redirect_hosts,
        password,
    )


def is_loopback_bind(host: str) -> bool:
    return host in _LOOPBACK_HOSTS
