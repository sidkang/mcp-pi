# Operations (container)

mcp-pi runs on the Docker network `services` with **no host port publish**. Ingress (Cloudflare Tunnel) is another container on the same network.

## Compose

On this box, start it with the gateway stack:

```bash
docker compose -p services --env-file /home/dev/.compose.env \
  -f /workspace/services/compose.yml up -d mcp-pi
```

The repo also has `compose.yaml` for a standalone project. Both use `container_name: mcp-pi` — do not run them at the same time.

```bash
docker compose logs -f mcp-pi
docker compose build mcp-pi && docker compose up -d mcp-pi
```

Defaults:

| Item | Value |
| --- | --- |
| Bind inside container | `0.0.0.0:8765` |
| Host publish | none |
| Docker DNS | `mcp-pi:8765` |
| MCP path | `/mcp` |
| Workspace | `/workspaces` (bind from `${MCP_PI_HOST_WORKSPACE:-.}` or `/workspace/devs/mcp-pi` in the services stack). Do not point this at the whole guest tree if it contains gateway secrets. |

Tunnel origin: `http://mcp-pi:8765/mcp`.

## Image vs workspace mount

`Dockerfile` installs the Python package at **build** time (`COPY mcp_pi` + `pip install .`). Changing `mcp_pi/` on the host does **not** update a running container and does **not** corrupt the image; the image is just stale until rebuild.

`/workspaces` is a bind mount of the **guest workspace** (code ChatGPT should edit). Those files are live. That is a different tree from the installed server unless you pointed `MCP_PI_HOST_WORKSPACE` at this repo.

## Health

Call the `health` MCP tool for a static snapshot (`service`, `version`, `status`, `timestamp_utc`, `workspace_root`).

Process liveness: container running + TCP accept on `mcp-pi:8765` from another container on `services`.

## Bind rules

- Bare `pip` / host run defaults to loopback `127.0.0.1`.
- Compose sets `MCP_PI_HOST=0.0.0.0` so Docker DNS can reach the process.
- Allowed bind hosts: `127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, `::`.
- Do not publish `8765` on the host; use `http://mcp-pi:8765` on the `services` network.

## Public Host / Origin

`MCP_PI_PUBLIC_HOST` + `MCP_PI_PUBLIC_ORIGIN` (paired, HTTPS) extend FastMCP's Host/Origin allowlist so the tunnel's public hostname is not rejected by DNS-rebinding protection. They are **not** authentication. Set these to the hostname Cloudflare presents.

## Shell note

`bash` uses the container user and workspace cwd. File tools confine paths; the shell itself cannot be fully jailed inside the process. Treat the container as the sandbox.
