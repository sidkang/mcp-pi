import pytest

from mcp_pi.settings import SettingsError, load_settings

_TEST_PASSWORD = "test-owner-password-ok"


def test_defaults_are_loopback_with_workspaces():
    cfg = load_settings(env={})
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8765
    assert cfg.path == "/mcp"
    assert cfg.workspace_root == "/workspaces"
    assert cfg.public_host is None
    assert cfg.public_origin is None
    assert cfg.oauth_enabled is False
    assert cfg.oauth_owner_password is None


def test_all_interfaces_bind_requires_oauth():
    with pytest.raises(SettingsError, match="non-loopback MCP_PI_HOST requires OAuth"):
        load_settings(env={"MCP_PI_HOST": "0.0.0.0"})
    cfg = load_settings(
        env={
            "MCP_PI_HOST": "0.0.0.0",
            "MCP_PI_PUBLIC_HOST": "mcp.example.com",
            "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
            "MCP_PI_OAUTH_OWNER_PASSWORD": _TEST_PASSWORD,
        }
    )
    assert cfg.host == "0.0.0.0"
    assert cfg.oauth_enabled is True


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


def test_public_origin_requires_owner_password_and_enables_oauth():
    with pytest.raises(SettingsError, match="OAUTH_OWNER_PASSWORD"):
        load_settings(
            env={
                "MCP_PI_PUBLIC_HOST": "mcp.example.com",
                "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
            }
        )
    cfg = load_settings(
        env={
            "MCP_PI_PUBLIC_HOST": "mcp.example.com",
            "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
            "MCP_PI_OAUTH_OWNER_PASSWORD": _TEST_PASSWORD,
        }
    )
    assert cfg.host == "127.0.0.1"
    assert cfg.public_host == "mcp.example.com"
    assert cfg.public_origin == "https://mcp.example.com"
    assert cfg.oauth_enabled is True
    assert cfg.oauth_resource == "https://mcp.example.com/mcp"
    assert cfg.oauth_owner_password == _TEST_PASSWORD
    assert "oauth_owner_password" not in repr(cfg)


def test_weak_owner_password_rejected():
    with pytest.raises(SettingsError, match="at least 16|denylist|weak"):
        load_settings(
            env={
                "MCP_PI_PUBLIC_HOST": "mcp.example.com",
                "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
                "MCP_PI_OAUTH_OWNER_PASSWORD": "short",
            }
        )
    with pytest.raises(SettingsError, match="denylist|weak"):
        load_settings(
            env={
                "MCP_PI_PUBLIC_HOST": "mcp.example.com",
                "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
                "MCP_PI_OAUTH_OWNER_PASSWORD": "changemechangeme",
            }
        )


def test_cannot_disable_oauth_when_public_origin_set():
    with pytest.raises(SettingsError, match="OAUTH_ENABLED=0"):
        load_settings(
            env={
                "MCP_PI_PUBLIC_HOST": "mcp.example.com",
                "MCP_PI_PUBLIC_ORIGIN": "https://mcp.example.com",
                "MCP_PI_OAUTH_OWNER_PASSWORD": _TEST_PASSWORD,
                "MCP_PI_OAUTH_ENABLED": "0",
            }
        )


def test_oauth_enabled_without_public_origin_rejected():
    with pytest.raises(SettingsError, match="PUBLIC_HOST|PUBLIC_ORIGIN"):
        load_settings(env={"MCP_PI_OAUTH_ENABLED": "1", "MCP_PI_OAUTH_OWNER_PASSWORD": _TEST_PASSWORD})


def test_process_env_password_is_scrubbed_after_load(monkeypatch):
    import os

    monkeypatch.setenv("MCP_PI_PUBLIC_HOST", "mcp.example.com")
    monkeypatch.setenv("MCP_PI_PUBLIC_ORIGIN", "https://mcp.example.com")
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD", _TEST_PASSWORD)
    cfg = load_settings()
    assert cfg.oauth_owner_password == _TEST_PASSWORD
    assert "MCP_PI_OAUTH_OWNER_PASSWORD" not in os.environ


def test_password_file_is_read_and_unlinked(tmp_path, monkeypatch):
    import os

    pwfile = tmp_path / "owner.pw"
    pwfile.write_text(_TEST_PASSWORD, encoding="utf-8")
    monkeypatch.setenv("MCP_PI_PUBLIC_HOST", "mcp.example.com")
    monkeypatch.setenv("MCP_PI_PUBLIC_ORIGIN", "https://mcp.example.com")
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD_FILE", str(pwfile))
    monkeypatch.setenv("MCP_PI_OAUTH_OWNER_PASSWORD_FILE_UNLINK", "1")
    monkeypatch.delenv("MCP_PI_OAUTH_OWNER_PASSWORD", raising=False)
    cfg = load_settings()
    assert cfg.oauth_owner_password == _TEST_PASSWORD
    assert not pwfile.exists()
    assert "MCP_PI_OAUTH_OWNER_PASSWORD_FILE" not in os.environ
