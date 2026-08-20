#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python -m compileall -q mcp_pi tests
python - <<'PY'
from mcp_pi.settings import load_settings
from mcp_pi.server import build_server, registered_tool_names

cfg = load_settings(env={})
assert cfg.host == "127.0.0.1"
assert cfg.workspace_root == "/workspaces"
assert cfg.port == 8765
assert cfg.path == "/mcp"

server = build_server(cfg)
assert registered_tool_names(server) == ["bash", "edit", "health", "read", "write"]
print("settings_and_tools=PASS")
PY

test -f Dockerfile
test -f compose.yaml
test -f .env.example
grep -q 'container_name: mcp-pi' compose.yaml
grep -q 'MCP_PI_HOST' compose.yaml
grep -q 'MCP_PI_WORKSPACE_ROOT=/workspaces' compose.yaml || grep -q 'MCP_PI_WORKSPACE_ROOT: "/workspaces"' compose.yaml
grep -q 'external: true' compose.yaml
if grep -qE '^[[:space:]]*ports:' compose.yaml; then
  echo "compose.yaml must not publish host ports; use Docker DNS mcp-pi:8765" >&2
  exit 1
fi
grep -q 'MCP_PI_OAUTH_OWNER_PASSWORD' compose.yaml
# Compose must reference the env var, never embed a literal password assignment.
if grep -qE 'MCP_PI_OAUTH_OWNER_PASSWORD:[[:space:]]*["'\''][^"$\{]' compose.yaml; then
  echo "compose.yaml must not hardcode MCP_PI_OAUTH_OWNER_PASSWORD" >&2
  exit 1
fi
if [[ -f ../services/compose.yml ]]; then
  grep -q 'MCP_PI_OAUTH_OWNER_PASSWORD' ../services/compose.yml
  if grep -qE 'MCP_PI_OAUTH_OWNER_PASSWORD:[[:space:]]*["'\''][^"$\{]' ../services/compose.yml; then
    echo "services/compose.yml must not hardcode MCP_PI_OAUTH_OWNER_PASSWORD" >&2
    exit 1
  fi
fi
echo "docker_files=PASS"

if python -c 'import pytest, mcp' >/dev/null 2>&1; then
  python -m pytest
else
  echo "pytest_with_mcp=SKIP (install test dependencies with: pip install -e '.[test]')"
fi
