from mcp_pi.server import _transport_security, build_server, registered_tool_names
from mcp_pi.settings import load_settings


def test_transport_allowlist_is_loopback_only_by_default():
    security = _transport_security(load_settings(env={}))
    assert security.enable_dns_rebinding_protection is True
    assert "127.0.0.1:8765" in security.allowed_hosts
    assert security.allowed_origins == []


def test_configured_public_origin_only_extends_transport_allowlist():
    cfg = load_settings(
        env={
            "MCP_PI_PUBLIC_HOST": "mcp.example.com",
            "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
            "MCP_PI_HOST": "0.0.0.0",
            "MCP_PI_OAUTH_OWNER_PASSWORD": "test-owner-password-ok",
        }
    )
    security = _transport_security(cfg)
    assert "mcp.example.com" in security.allowed_hosts
    assert "mcp.example.com:*" in security.allowed_hosts
    assert "mcp-pi" in security.allowed_hosts
    assert security.allowed_origins == ["https://mcp.example.com"]
    assert cfg.host == "0.0.0.0"
    assert cfg.oauth_enabled is True


def test_loopback_bind_does_not_allow_docker_dns_host():
    security = _transport_security(load_settings(env={}))
    assert "mcp-pi" not in security.allowed_hosts


def test_build_server_registers_pi_tools():
    cfg = load_settings(env={"MCP_PI_WORKSPACE_ROOT": "/tmp"})
    server = build_server(cfg)
    assert registered_tool_names(server) == ["bash", "edit", "health", "read", "write"]
