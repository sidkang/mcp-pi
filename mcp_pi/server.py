"""FastMCP Streamable HTTP server with Pi-style coding tools."""
from __future__ import annotations

import asyncio
import logging
import sys
from importlib.resources import files
from typing import Annotated, Any

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError as FastMCPToolError
from mcp.server.fastmcp.utilities.types import Image
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field

from .oauth import build_oauth_provider, register_oauth_http_routes
from .paths import PathEscapeError
from .settings import SERVICE_NAME, Settings, is_loopback_bind, load_settings
from .tools import ReadResult, ToolError, bash_async, edit_file, health, read_file, write_file

logger = logging.getLogger(__name__)
INSTRUCTIONS_RESOURCE = "INSTRUCTIONS.md"
READ_TOOL_DESCRIPTION = (
    "Read a file. Supports text and images (jpg, png, gif, webp, bmp). "
    "Images are returned as attachments. For text files, file content is limited to "
    "2000 lines or 51200 bytes (whichever is hit first); a continuation footer is "
    "added separately. offset is a 1-indexed line number (minimum 1). "
    "Use offset/limit for large files. When you need the full file, continue with offset until complete."
)
WRITE_TOOL_DESCRIPTION = (
    "Write content to a file. Creates the file if it doesn't exist, overwrites if it does. "
    "Automatically creates parent directories. Content is UTF-8 text, at most 5242880 characters."
)
EDIT_TOOL_DESCRIPTION = (
    "Edit a single file using exact text replacement. Every edits[].oldText must match a unique, "
    "non-overlapping region of the original file. If two changes affect the same block or nearby "
    "lines, merge them into one edit instead of emitting overlapping edits. Do not include large "
    "unchanged regions just to connect distant changes."
)
BASH_TOOL_DESCRIPTION = (
    "Execute a bash command in the current working directory. Returns stdout and stderr. "
    "Output is truncated to last 2000 lines or 50KB (whichever is hit first). If truncated, "
    "full output is saved to a temp file. Optionally provide a timeout in seconds."
)


class EditReplacement(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    oldText: str = Field(
        min_length=1,
        description=(
            "Exact text for one targeted replacement. It must be unique in the original file "
            "and must not overlap with any other edits[].oldText in the same call."
        ),
    )
    newText: str = Field(description="Replacement text for this targeted edit.")


def _load_instructions() -> str:
    text = files("mcp_pi").joinpath(INSTRUCTIONS_RESOURCE).read_text(encoding="utf-8").strip()
    if not text:
        raise RuntimeError("mcp-pi instructions resource is empty")
    return text


def _transport_security(cfg: Settings) -> TransportSecuritySettings:
    allowed_hosts = [f"127.0.0.1:{cfg.port}", f"localhost:{cfg.port}", f"[::1]:{cfg.port}"]
    allowed_origins: list[str] = []
    if not is_loopback_bind(cfg.host):
        # Sibling containers (Cloudflare Tunnel origin) use Docker DNS.
        allowed_hosts.extend(["mcp-pi", f"mcp-pi:{cfg.port}", "mcp-pi:*"])
    if cfg.public_host and cfg.public_origin:
        allowed_hosts.extend(
            [cfg.public_host, f"{cfg.public_host}:443", f"{cfg.public_host}:*"]
        )
        allowed_origins.append(cfg.public_origin)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def _read_tool_payload(result: ReadResult) -> Any:
    if result.image is not None:
        subtype = (result.mime_type or "application/octet-stream").split("/", 1)[-1]
        return [result.text, Image(data=result.image, format=subtype)]
    return result.text


def _error_text(exc: Exception) -> str:
    return str(exc)


def build_server(settings: Settings | None = None) -> FastMCP:
    cfg = settings if settings is not None else load_settings()

    auth_settings: AuthSettings | None = None
    auth_provider = None
    if cfg.oauth_enabled:
        assert cfg.public_origin is not None
        assert cfg.oauth_resource is not None
        auth_provider = build_oauth_provider(cfg)
        auth_settings = AuthSettings(
            issuer_url=AnyHttpUrl(cfg.public_origin),
            resource_server_url=AnyHttpUrl(cfg.oauth_resource),
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=None,
        )

    server = FastMCP(
        name=SERVICE_NAME,
        instructions=_load_instructions(),
        host=cfg.host,
        port=cfg.port,
        streamable_http_path=cfg.path,
        stateless_http=True,
        json_response=True,
        log_level="WARNING",
        transport_security=_transport_security(cfg),
        auth=auth_settings,
        auth_server_provider=auth_provider,
    )

    if auth_provider is not None:
        register_oauth_http_routes(server, auth_provider, cfg)

    @server.tool(name="health", description="Return a static service health snapshot. Takes no arguments.")
    def health_tool() -> dict[str, Any]:
        return dict(health(cfg))

    @server.tool(name="read", description=READ_TOOL_DESCRIPTION)
    async def read_tool(
        path: str,
        offset: Annotated[
            int | None,
            Field(ge=1, description="Line number to start reading from (1-indexed)"),
        ] = None,
        limit: Annotated[
            int | None,
            Field(ge=1, description="Maximum number of lines to read"),
        ] = None,
    ) -> Any:
        try:
            result = await asyncio.to_thread(read_file, cfg, path, offset=offset, limit=limit)
            return _read_tool_payload(result)
        except (ToolError, PathEscapeError, OSError) as exc:
            raise FastMCPToolError(_error_text(exc)) from exc

    @server.tool(name="write", description=WRITE_TOOL_DESCRIPTION)
    async def write_tool(
        path: str,
        content: Annotated[str, Field(description="UTF-8 file content to write")],
    ) -> str:
        try:
            return await asyncio.to_thread(write_file, cfg, path, content)
        except (ToolError, PathEscapeError, OSError) as exc:
            raise FastMCPToolError(_error_text(exc)) from exc

    @server.tool(name="edit", description=EDIT_TOOL_DESCRIPTION)
    async def edit_tool(
        path: str,
        edits: Annotated[
            list[EditReplacement],
            Field(
                min_length=1,
                description=(
                    "One or more targeted replacements. Each edit is matched against the original "
                    "file, not incrementally. Do not include overlapping or nested edits. If two "
                    "changes touch the same block or nearby lines, merge them into one edit instead."
                ),
            ),
        ],
    ) -> str:
        try:
            payload = [item.model_dump() for item in edits]
            return await asyncio.to_thread(edit_file, cfg, path, payload)
        except (ToolError, PathEscapeError, OSError) as exc:
            raise FastMCPToolError(_error_text(exc)) from exc

    @server.tool(name="bash", description=BASH_TOOL_DESCRIPTION)
    async def bash_tool(
        command: Annotated[str, Field(description="Bash command to execute")],
        timeout: Annotated[
            float | None,
            Field(
                default=None,
                gt=0,
                description="Timeout in seconds (optional, no default timeout)",
            ),
        ] = None,
        timeout_ms: Annotated[
            int | None,
            Field(
                default=None,
                gt=0,
                description=(
                    "Deprecated. Timeout in milliseconds. Prefer timeout (seconds). "
                    "Ignored when timeout is also set."
                ),
            ),
        ] = None,
    ) -> str:
        try:
            return await bash_async(cfg, command, timeout=timeout, timeout_ms=timeout_ms)
        except (ToolError, PathEscapeError, OSError) as exc:
            raise FastMCPToolError(_error_text(exc)) from exc

    return server


def registered_tool_names(server: FastMCP) -> list[str]:
    """Return registered tool names for tests."""
    tools = getattr(server, "_tool_manager", None)
    if tools is None:
        raise RuntimeError("FastMCP tool manager unavailable")
    listing = getattr(tools, "list_tools", None)
    if callable(listing):
        names = []
        for item in listing():
            name = getattr(item, "name", None)
            if name is None and isinstance(item, dict):
                name = item.get("name")
            if name is not None:
                names.append(str(name))
        return sorted(names)
    # Fallback: internal dict used by some FastMCP versions.
    by_name = getattr(tools, "_tools", None)
    if isinstance(by_name, dict):
        return sorted(str(k) for k in by_name)
    raise RuntimeError("unable to inspect FastMCP tools")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    cfg = load_settings()
    # load_settings() already dropped the owner password from os.environ.
    if cfg.oauth_enabled:
        logger.info(
            "event=startup service=%s host=%s port=%s path=%s workspace_root=%s oauth=on issuer=%s resource=%s",
            SERVICE_NAME,
            cfg.host,
            cfg.port,
            cfg.path,
            cfg.workspace_root,
            cfg.public_origin,
            cfg.oauth_resource,
        )
    else:
        logger.info(
            "event=startup service=%s host=%s port=%s path=%s workspace_root=%s oauth=off",
            SERVICE_NAME,
            cfg.host,
            cfg.port,
            cfg.path,
            cfg.workspace_root,
        )
    build_server(cfg).run(transport="streamable-http")
    return 0


if __name__ == "__main__":
    sys.exit(main())
