# Operations (container)

mcp-pi is meant to run as a sibling container with a published loopback port. External tunnel/ingress is another host process.

## Compose

```bash
docker compose up --build -d
docker compose logs -f mcp-pi
docker compose down
```

Defaults:

| Item | Value |
| --- | --- |
| Bind inside container | `0.0.0.0:8765` |
| Host publish | `127.0.0.1:8765:8765` |
| MCP path | `/mcp` |
| Workspace | `/workspaces` (bind from `${MCP_PI_HOST_WORKSPACE:-.}`) |

## Health

Call the `health` MCP tool for a static snapshot (`service`, `version`, `status`, `timestamp_utc`, `workspace_root`).

Process liveness: container running + TCP accept on the published port.

## Bind / publish rules

- Bare `pip` / host run defaults to loopback `127.0.0.1`.
- Compose sets `MCP_PI_HOST=0.0.0.0` so Docker can publish the port.
- Allowed bind hosts: `127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, `::`.
- Always publish to host loopback only (`127.0.0.1:8765:8765`), not `0.0.0.0:8765` on the host, unless you intentionally rely on another auth boundary.

## Public Host / Origin

`MCP_PI_PUBLIC_HOST` + `MCP_PI_PUBLIC_ORIGIN` (paired, HTTPS) extend FastMCP's Host/Origin allowlist so an external tunnel's public hostname is not rejected by DNS-rebinding protection. They are **not** authentication.

## Shell note

`bash` uses the container user and workspace cwd. File tools confine paths; the shell itself cannot be fully jailed inside the process. Treat the container as the sandbox.
