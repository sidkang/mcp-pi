# Operations (container)

mcp-pi runs on the Docker network `services` with **no host port publish**. Ingress (Cloudflare Tunnel) is another container on the same network.

## Compose

On this box, start it with the gateway stack:

```bash
docker compose -p services --env-file /home/dev/.compose.env \
  -f /workspace/services/compose.yml up -d --build mcp-pi
```

The owner password and OAuth state are **not** in the guest workspace. On this box they live with the other gateway secrets/data:

- Password: host `/workspace/host/init/.env` (`MCP_PI_OAUTH_OWNER_PASSWORD`) and `/workspace/host/data/mcp-pi/owner-password`
- Clients/tokens: `/workspace/host/data/mcp-pi/.oauth-clients.json` (container `/data`, mode `0600`)

Compose sets `MCP_PI_OAUTH_OWNER_PASSWORD_FILE=/data/owner-password` so an Agent recreate (which cannot write the read-only `/home/dev/.compose.env`) still starts. Do not put these files under `/workspace/devs`.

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
| Workspace | `/workspace` (bind from `${MCP_PI_HOST_WORKSPACE:-.}` or `/workspace/devs` in the services stack — host `devs`, no extra `s`). |
| Auth | OAuth 2.1 when `MCP_PI_PUBLIC_ORIGIN` is set |

Tunnel origin: forward the **hostname** to `http://mcp-pi:8765` (all paths). Discovery uses `/.well-known/...`, consent is `/consent`, MCP is `/mcp`.

## OAuth (owner password + DCR)

When `MCP_PI_PUBLIC_HOST` + `MCP_PI_PUBLIC_ORIGIN` are set:

- OAuth is **mandatory**. `MCP_PI_OAUTH_ENABLED=0` is rejected.
- `MCP_PI_OAUTH_OWNER_PASSWORD` is required (min 16 characters). On this box store it in host `/workspace/host/init/.env` and `/workspace/host/data/mcp-pi/owner-password`. Never commit it. Do not leave it under the ChatGPT workspace bind.
- Recreating the container without a password file/env will fail startup (public origin requires OAuth).
- mcp-pi is both Authorization Server and Resource Server (single-user).
- Dynamic Client Registration (`/register`) is enabled for ChatGPT.
- DCR clients, access tokens, and refresh tokens persist to `/data/.oauth-clients.json` (`/workspace/host/data/mcp-pi/.oauth-clients.json` on the host). Recreating **only** mcp-pi should keep ChatGPT's connector without a new Allow, as long as the refresh token has not expired (30 days). Authorization codes and in-flight consent rows stay in memory. ChatGPT refreshes access tokens by itself; the owner does not need a periodic Allow.
- Consent tickets are HMAC-signed with `/data/consent-ticket.key` (random 32 bytes, mode `0600`), independent of the owner password. A missing or unreadable state file fails closed; corrupt JSON is copied to `*.corrupt-<timestamp>` and left in place (startup refuses to wipe it).
- `read` / `write` / `edit` run off the event loop; `bash` is asyncio. stdout and stderr are merged and tailed to the last 2000 lines or 50KB (a workspace `bash-*.log` holds the rest when truncated). Optional `timeout` is in seconds with no default; deprecated `timeout_ms` (milliseconds) is converted when `timeout` is omitted. Values above 600 seconds are rejected rather than silently capped. Client cancel kills the bash process group.

### ChatGPT connector form

| Field | Value |
| --- | --- |
| Server URL | `https://<public-host>/mcp` |
| Authentication | OAuth |
| Client ID | empty (DCR) |
| Client Secret | empty (ChatGPT stores whatever DCR returns) |

Browser flow: ChatGPT → `/authorize` → `/consent` (enter owner password) → redirect back with `code` → `/token` (PKCE S256).

Do **not** put Cloudflare Access (or similar interactive edge auth) in front of the MCP hostname. ChatGPT's backend client cannot complete that challenge; OAuth on mcp-pi is the gate.

Optional: `MCP_PI_OAUTH_REDIRECT_HOSTS` — comma-separated host suffixes. Defaults include `chatgpt.com`, `platform.openai.com`, `chat.openai.com`, `localhost`, `127.0.0.1`.

## Image vs workspace mount

`Dockerfile` installs the Python package at **build** time (`COPY mcp_pi` + `pip install .`). Changing `mcp_pi/` on the host does **not** update a running container and does **not** corrupt the image; the image is just stale until rebuild.

`/workspace` is a bind mount of the **guest workspace** (code ChatGPT should edit). On this box that is host `devs`. OAuth secrets are a separate bind: host `/workspace/host/data/mcp-pi` → `/data`.

## Health

Call the `health` MCP tool for a static snapshot (`service`, `version`, `status`, `timestamp_utc`, `workspace_root`). Without a Bearer token on a public deployment, `/mcp` returns **401**.

Process liveness: container running + TCP accept on `mcp-pi:8765` from another container on `services`.

## Bind rules

- Bare `pip` / host run defaults to loopback `127.0.0.1` (OAuth off unless you set a public origin).
- Compose sets `MCP_PI_HOST=0.0.0.0` so Docker DNS can reach the process.
- Allowed bind hosts: `127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, `::`.
- Binding `0.0.0.0` / `::` **requires** OAuth (public origin + owner password). Anonymous MCP is loopback-only.
- The container entrypoint copies the owner password into a temp file and `unset`s `MCP_PI_OAUTH_OWNER_PASSWORD` before exec. The Python process then reads and deletes that file, so `printenv` / `/proc/1/environ` cannot recover it.
- The server stays **uid 0** so bind-mounted workspace files keep the host dockerd user's ownership (rootless Docker). Do not switch the image to `USER 1000`. `bash` children apply a Landlock allow-list (`/workspace`, `/tmp`, plus system dirs) so they cannot read `/data` even as the same uid. File tools still reject paths outside `workspace_root`.
- Do not publish `8765` on the host; use `http://mcp-pi:8765` on the `services` network.

## Public Host / Origin

`MCP_PI_PUBLIC_HOST` + `MCP_PI_PUBLIC_ORIGIN` (paired, HTTPS) extend FastMCP's Host/Origin allowlist **and** enable OAuth. The allowlist alone is **not** authentication; Bearer tokens are.

## Shell note

`bash` uses the container user and workspace cwd, with an allow-listed environment (`PATH`, `HOME`/`PWD` at the workspace, locale, `TERM`, and similar). File tools confine paths and reject FIFOs/devices; `bash` itself is Landlock'd but not a full jail. Treat the container as the sandbox.
