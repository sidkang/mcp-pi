# mcp-pi

Pi-style MCP coding server that runs **inside a local container**, with guest workspace `/workspaces`.

Derived from [haru-vps-mcp](https://github.com/kohaku4yz/haru-vps-mcp). This project replaces the Haru loopback mcp-proxy + filesystem/shell composition with **one FastMCP process** that implements `read` / `write` / `edit` / `bash` directly in Python.

简短说明：mcp-pi 是容器内的 Pi 风格 MCP 编码服务，工作区固定为 `/workspaces`；公网隧道/ingress 由宿主机其它进程负责，本仓库不包含。

## What it is

```text
MCP client (e.g. ChatGPT developer mode)
        |
  external HTTPS tunnel / ingress
  (someone else; not shipped here)
        |
        v
 host loopback 127.0.0.1:8765
        |
        v
 mcp-pi container
   tools: health, read, write, edit, bash
   workspace: /workspaces
```

- **Sandbox = the container.** File tools refuse path escape from `workspace_root`.
- **`bash` is not a full jail** — it runs as the container user with cwd at `/workspaces`.
- **No** OpenAI Secure Tunnel, cloudflared, Caddy public ingress, or VPS systemd product path.

## Tools

| Tool | Role |
| --- | --- |
| `health` | Static service snapshot |
| `read` | Read a text file (optional line offset/limit) |
| `write` | Create/overwrite a text file |
| `edit` | Unique string replace (`oldText` must match exactly once) |
| `bash` | Shell command (`timeout_ms` default 120s) |

Prefer `edit` for small changes, `write` for new files, `bash` for `ls` / `rg` / `git` / tests.

## Quick start (Docker)

```bash
docker compose up --build
```

Compose publishes **`127.0.0.1:8765:8765`** only and mounts `${MCP_PI_HOST_WORKSPACE:-.}:/workspaces`.

Point ChatGPT (or another MCP client) at the **external** HTTPS URL that forwards to `http://127.0.0.1:8765/mcp`. OAuth/tunnel setup is out of scope for mcp-pi.

Optional Host/Origin allowlist (DNS-rebinding protection only, **not auth**):

```bash
# in compose environment or process env
MCP_PI_PUBLIC_HOST=mcp.example.com
MCP_PI_PUBLIC_ORIGIN=https://mcp.example.com
```

See `.env.example`.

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

Defaults: bind `127.0.0.1:8765`, path `/mcp`, workspace `/workspaces`. For Docker publish, set `MCP_PI_HOST=0.0.0.0` (compose does this). Other non-loopback unicast binds are rejected.

## Ops

See [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

## License

MIT. See [LICENSE](LICENSE). Package dependencies: [`THIRD-PARTY.md`](THIRD-PARTY.md).
