import pytest

from mcp_pi.settings import SettingsError, load_settings


def test_defaults_are_loopback_with_workspaces():
    cfg = load_settings(env={})
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8765
    assert cfg.path == "/mcp"
    assert cfg.workspace_root == "/workspaces"
    assert cfg.public_host is None
    assert cfg.public_origin is None


def test_all_interfaces_bind_allowed_for_docker():
    cfg = load_settings(env={"MCP_PI_HOST": "0.0.0.0"})
    assert cfg.host == "0.0.0.0"
    cfg6 = load_settings(env={"MCP_PI_HOST": "::"})
    assert cfg6.host == "::"


def test_rejects_other_non_loopback_unicast():
    with pytest.raises(SettingsError, match="loopback|all-interfaces|allowed"):
        load_settings(env={"MCP_PI_HOST": "192.168.1.10"})


def test_workspace_root_must_be_absolute():
    with pytest.raises(SettingsError, match="absolute"):
        load_settings(env={"MCP_PI_WORKSPACE_ROOT": "workspaces"})


def test_public_host_and_origin_must_be_paired_and_https():
    with pytest.raises(SettingsError, match="set together"):
        load_settings(env={"MCP_PI_PUBLIC_HOST": "mcp.example.com"})
    with pytest.raises(SettingsError, match="https"):
        load_settings(
            env={
                "MCP_PI_PUBLIC_HOST": "mcp.example.com",
                "MCP_PI_PUBLIC_ORIGIN": "http://mcp.example.com",
            }
        )


def test_public_origin_pair_is_accepted_but_does_not_change_bind():
    cfg = load_settings(
        env={
            "MCP_PI_PUBLIC_HOST": "mcp.example.com",
            "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
        }
    )
    assert cfg.host == "127.0.0.1"
    assert cfg.public_host == "mcp.example.com"
    assert cfg.public_origin == "https://mcp.example.com"
