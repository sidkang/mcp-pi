# mcp-pi

Pi-style MCP coding server that runs **inside a local container**, with guest workspace `/workspace`.

Derived from [haru-vps-mcp](https://github.com/kohaku4yz/haru-vps-mcp). This project replaces the Haru loopback mcp-proxy + filesystem/shell composition with **one FastMCP process** that implements `read` / `write` / `edit` / `bash` directly in Python.

简短说明：mcp-pi 是容器内的 Pi 风格 MCP 编码服务，工作区固定为 `/workspace`；公网隧道/ingress 由宿主机其它进程负责，本仓库不包含。公网部署时启用 OAuth（所有者密码同意 + DCR）。

## What it is

```text
MCP client (e.g. ChatGPT developer mode)
        |
  OAuth 2.1 (AS+RS in mcp-pi) + Bearer on /mcp
        |
  Cloudflare Tunnel (or other ingress)
        |
        v
 Docker network  http://mcp-pi:8765/mcp
        |
        v
 mcp-pi container
   tools: health, read, write, edit, bash
   workspace: /workspace
```

- **Sandbox = the container.** File tools refuse path escape from `workspace_root`.
- **`bash` is not a full jail** — it runs as the container user with cwd at `/workspace`.
- **No** OpenAI Secure Tunnel, cloudflared, Caddy public ingress, or VPS systemd product path.
- **Auth:** When `MCP_PI_PUBLIC_ORIGIN` is set, `/mcp` requires a Bearer access token. Host/Origin allowlists are **not** authentication.

## Tools

| Tool | Role |
| --- | --- |
| `health` | Static service snapshot |
| `read` | Read a text/image file (1-indexed `offset`/`limit`; 2000 lines / 51200 bytes of file content) |
| `write` | Create/overwrite a UTF-8 text file (creates parents; max 5242880 characters) |
| `edit` | Unique, non-overlapping replacements against the original file |
| `bash` | Shell command (optional `timeout` in seconds; deprecated `timeout_ms`; last 2000 lines / 50KB) |

Prefer `edit` for small changes, `write` for new files, `bash` for `ls` / `rg` / `git` / tests.

## Quick start (Docker)

```bash
docker compose up --build -d
```

No host port mapping. The service joins the external Docker network `services` as **`mcp-pi`**. Point Cloudflare Tunnel (already on that network) at **`http://mcp-pi:8765`** (all paths — OAuth discovery, authorize, consent, and `/mcp`).

On this box, the same service is also in `/workspace/services/compose.yml` (host bind paths). Do not start both stacks together.

`${MCP_PI_HOST_WORKSPACE:-.}` is bind-mounted at `/workspace` (guest workspace). That mount is **not** the installed server package.

The image copies `mcp_pi/` at **build** time (`Dockerfile` → `pip install .`). Editing this repo after `up` does not change the running server until you rebuild:

```bash
docker compose build mcp-pi && docker compose up -d mcp-pi
```

### Public origin + OAuth

```bash
MCP_PI_PUBLIC_HOST=mcp.example.com
MCP_PI_PUBLIC_ORIGIN=https://mcp.example.com
```

Put the owner password (16+ characters) in a gitignored `.oauth.env` next to `compose.yaml`:

```bash
MCP_PI_OAUTH_OWNER_PASSWORD=  # never commit a real value
```

Compose loads that file via `env_file`. Do not interpolate the password in the compose `environment:` mapping: an empty substitution would override the file.

With a public origin, OAuth cannot be disabled. Loopback unit tests without `PUBLIC_ORIGIN` stay anonymous.

### ChatGPT Pro (Developer Mode) connector

1. Server URL: `https://<your-host>/mcp`
2. Authentication: **OAuth**
3. Leave Client ID and Client Secret empty (Dynamic Client Registration)
4. Complete the browser consent page with the **owner password**
5. Do **not** put Cloudflare Access in front of this hostname (breaks the ChatGPT backend client)

See `.env.example` and [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

## Local (non-Docker) run

Python 3.10+.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[test]'
pytest
./deploy/verify.sh
mcp-pi
```

Defaults: bind `127.0.0.1:8765`, path `/mcp`, workspace `/workspace`, OAuth off. In Docker, compose sets `MCP_PI_HOST=0.0.0.0` so siblings on the `services` network can reach `mcp-pi:8765`. Other non-loopback unicast binds are rejected.

## Ops

See [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

## License

MIT. See [LICENSE](LICENSE). Package dependencies: [`THIRD-PARTY.md`](THIRD-PARTY.md).
