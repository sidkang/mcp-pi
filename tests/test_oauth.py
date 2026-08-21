from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from mcp_pi.server import build_server
from mcp_pi.settings import SettingsError, load_settings


@pytest.fixture(autouse=True)
def _isolate_oauth_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_PI_OAUTH_CLIENTS_PATH", str(tmp_path / ".oauth-clients.json"))


_PASSWORD = "test-owner-password-ok"
_REDIRECT = "https://chatgpt.com/connector/oauth/callback"
_HOST = "mcp.example.com"
_ORIGIN = "https://mcp.example.com"


def _oauth_env(tmp_path: Path) -> dict[str, str]:
    return {
        "MCP_PI_WORKSPACE_ROOT": str(tmp_path),
        "MCP_PI_PUBLIC_HOST": _HOST,
        "MCP_PI_PUBLIC_ORIGIN": _ORIGIN,
        "MCP_PI_OAUTH_OWNER_PASSWORD": _PASSWORD,
        "MCP_PI_HOST": "0.0.0.0",
        "MCP_PI_PATH": "/mcp",
    }


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def _mcp_headers(token: str | None = None) -> dict[str, str]:
    headers = {
        "Host": _HOST,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _register(client: TestClient, redirect_uri: str = _REDIRECT) -> dict:
    response = client.post(
        "/register",
        json={
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "ChatGPT",
        },
    )
    return response


def _continue_url(response) -> str:
    href = re.search(r'<a class="btn" href="([^"]+)"', response.text)
    if href is None:
        href = re.search(r'<a href="([^"]+)"', response.text)
    assert href is not None, response.text[:800]
    return html.unescape(href.group(1))


def test_settings_oauth_rules(tmp_path: Path):
    with pytest.raises(SettingsError, match="OAUTH_OWNER_PASSWORD"):
        load_settings(
            env={
                "MCP_PI_PUBLIC_HOST": _HOST,
                "MCP_PI_PUBLIC_ORIGIN": _ORIGIN,
                "MCP_PI_WORKSPACE_ROOT": str(tmp_path),
            }
        )
    with pytest.raises(SettingsError, match="at least 16|denylist|weak"):
        load_settings(
            env={
                "MCP_PI_PUBLIC_HOST": _HOST,
                "MCP_PI_PUBLIC_ORIGIN": _ORIGIN,
                "MCP_PI_WORKSPACE_ROOT": str(tmp_path),
                "MCP_PI_OAUTH_OWNER_PASSWORD": "password",
            }
        )
    cfg = load_settings(env={})
    assert cfg.oauth_enabled is False


def test_oauth_discovery_and_anonymous_mcp_rejected(tmp_path: Path):
    cfg = load_settings(env=_oauth_env(tmp_path))
    app = build_server(cfg).streamable_http_app()
    with TestClient(app) as client:
        prm_root = client.get("/.well-known/oauth-protected-resource")
        assert prm_root.status_code == 200
        body = prm_root.json()
        assert body["resource"].rstrip("/") == f"{_ORIGIN}/mcp"
        assert any(str(s).rstrip("/") == _ORIGIN for s in body["authorization_servers"])

        prm_path = client.get("/.well-known/oauth-protected-resource/mcp")
        assert prm_path.status_code == 200
        assert prm_path.json()["resource"].rstrip("/") == f"{_ORIGIN}/mcp"

        as_meta = client.get("/.well-known/oauth-authorization-server")
        assert as_meta.status_code == 200
        as_body = as_meta.json()
        assert "registration_endpoint" in as_body
        assert "S256" in as_body["code_challenge_methods_supported"]

        as_path = client.get("/.well-known/oauth-authorization-server/mcp")
        assert as_path.status_code == 200
        assert "S256" in as_path.json()["code_challenge_methods_supported"]

        unauth = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers=_mcp_headers(),
        )
        assert unauth.status_code == 401
        www = unauth.headers.get("www-authenticate", "")
        assert "resource_metadata" in www


def test_dcr_allowlist_authorize_consent_pkce_and_mcp(tmp_path: Path):
    (tmp_path / "ok.txt").write_text("hello\n", encoding="utf-8")
    cfg = load_settings(env=_oauth_env(tmp_path))
    app = build_server(cfg).streamable_http_app()
    with TestClient(app) as client:
        created = _register(client)
        assert created.status_code == 201
        client_id = created.json()["client_id"]
        client_secret = created.json()["client_secret"]
        assert client_id

        evil = client.post(
            "/register",
            json={
                "redirect_uris": ["https://evil.example/cb"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert evil.status_code == 400
        assert evil.json()["error"] == "invalid_redirect_uri"

        verifier, challenge = _pkce()
        state = "state-xyz"
        authorize = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
                "resource": f"{_ORIGIN}/mcp",
            },
            follow_redirects=False,
        )
        assert authorize.status_code == 302
        location = authorize.headers["location"]
        assert "/consent?tx=" in location
        tx = parse_qs(urlparse(location).query)["tx"][0]

        page = client.get(f"/consent?tx={tx}")
        assert page.status_code == 200
        assert _PASSWORD not in page.text
        assert _REDIRECT in page.text
        assert client_id in page.text
        assert "ChatGPT" in page.text
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)
        assert csrf is not None
        csrf_value = csrf.group(1)

        bad = client.post(
            "/consent",
            data={"tx": tx, "csrf": csrf_value, "password": "wrong-password-xx", "action": "allow"},
            follow_redirects=False,
        )
        assert bad.status_code == 401
        assert "code=" not in (bad.headers.get("location") or "")

        page = client.get(f"/consent?tx={tx}")
        csrf_value = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        good = client.post(
            "/consent",
            data={"tx": tx, "csrf": csrf_value, "password": _PASSWORD, "action": "allow"},
            follow_redirects=False,
        )
        assert good.status_code == 200
        cb = urlparse(_continue_url(good))
        assert cb.scheme == "https"
        assert cb.netloc == "chatgpt.com"
        q = parse_qs(cb.query)
        code = q["code"][0]
        assert q["state"][0] == state

        bad_pkce = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _REDIRECT,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": "not-the-real-verifier-value-xx",
            },
        )
        assert bad_pkce.status_code == 400
        assert bad_pkce.json()["error"] == "invalid_grant"

        token_resp = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _REDIRECT,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": verifier,
            },
        )
        assert token_resp.status_code == 200
        tokens = token_resp.json()
        assert tokens.get("access_token")
        assert tokens.get("refresh_token")
        access = tokens["access_token"]

        init = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"},
                },
            },
            headers=_mcp_headers(access),
        )
        assert init.status_code == 200
        assert init.json()["result"]["protocolVersion"]

        health = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "health", "arguments": {}},
            },
            headers=_mcp_headers(access),
        )
        assert health.status_code == 200
        health_body = health.json()
        assert health_body["result"]["structuredContent"]["service"] == "mcp-pi"

        jail = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read", "arguments": {"path": "../etc/passwd"}},
            },
            headers=_mcp_headers(access),
        )
        assert jail.status_code == 200
        jail_body = jail.json()
        assert jail_body["result"].get("isError") is True
        assert "escapes" in jail_body["result"]["content"][0]["text"].lower()


def test_redirect_host_suffix_is_not_a_prefix_bypass() -> None:
    from mcp_pi.oauth import RegistrationError, validate_redirect_uri
    from mcp_pi.settings import DEFAULT_OAUTH_REDIRECT_HOSTS

    validate_redirect_uri(
        "https://chatgpt.com/connector/oauth/callback",
        allow_suffixes=DEFAULT_OAUTH_REDIRECT_HOSTS,
    )
    validate_redirect_uri(
        "https://chatgpt.com/connector/oauth/callback",
        allow_suffixes=DEFAULT_OAUTH_REDIRECT_HOSTS,
    )
    for uri in (
        "https://notchatgpt.com/cb",
        "https://chatgpt.com.evil.example/cb",
        "http://127.chatgpt.com/cb",
        "javascript:alert(1)",
    ):
        with pytest.raises(RegistrationError):
            validate_redirect_uri(uri, allow_suffixes=DEFAULT_OAUTH_REDIRECT_HOSTS)


def test_unknown_consent_failures_do_not_lock_owner(tmp_path: Path) -> None:
    cfg = load_settings(env=_oauth_env(tmp_path))
    app = build_server(cfg).streamable_http_app()
    with TestClient(app) as client:
        for _ in range(20):
            response = client.post(
                "/consent",
                data={"tx": "missing", "csrf": "nope", "password": "wrong-password-xx", "action": "allow"},
                follow_redirects=False,
            )
            assert response.status_code in {400, 401}

        created = _register(client)
        assert created.status_code == 201
        client_id = created.json()["client_id"]
        verifier, challenge = _pkce()
        authorize = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "after-spam",
                "resource": f"{_ORIGIN}/mcp",
            },
            follow_redirects=False,
        )
        assert authorize.status_code == 302
        tx = parse_qs(urlparse(authorize.headers["location"]).query)["tx"][0]
        page = client.get(f"/consent?tx={tx}")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)
        assert csrf is not None
        good = client.post(
            "/consent",
            data={"tx": tx, "csrf": csrf.group(1), "password": _PASSWORD, "action": "allow"},
            follow_redirects=False,
        )
        assert good.status_code == 200
        assert "code=" in _continue_url(good)


def test_consent_post_accepts_tx_in_query_string(tmp_path: Path) -> None:
    cfg = load_settings(env=_oauth_env(tmp_path))
    app = build_server(cfg).streamable_http_app()
    with TestClient(app) as client:
        created = _register(client)
        client_id = created.json()["client_id"]
        _verifier, challenge = _pkce()
        authorize = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "query-tx",
                "resource": f"{_ORIGIN}/mcp",
            },
            follow_redirects=False,
        )
        tx = parse_qs(urlparse(authorize.headers["location"]).query)["tx"][0]
        page = client.get(f"/consent?tx={tx}")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)
        assert csrf is not None
        good = client.post(
            f"/consent?tx={tx}",
            data={"csrf": csrf.group(1), "password": _PASSWORD, "action": "allow"},
            follow_redirects=False,
        )
        assert good.status_code == 200
        assert "code=" in _continue_url(good)


def test_signed_consent_ticket_survives_memory_loss() -> None:
    from mcp_pi.oauth import OwnerPasswordOAuthProvider, _PendingConsent, encode_consent_ticket
    from mcp_pi.settings import DEFAULT_OAUTH_REDIRECT_HOSTS

    provider = OwnerPasswordOAuthProvider(
        issuer=_ORIGIN,
        resource=f"{_ORIGIN}/mcp",
        owner_password=_PASSWORD,
        redirect_hosts=DEFAULT_OAUTH_REDIRECT_HOSTS,
    )
    pending = _PendingConsent(
        tx_id="tx1",
        csrf="csrf1",
        client_id="cid",
        client_name="ChatGPT",
        redirect_uri=_REDIRECT,
        redirect_uri_provided_explicitly=True,
        code_challenge="challenge",
        state="st",
        resource=f"{_ORIGIN}/mcp",
        scopes=[],
        created_at=time.time(),
    )
    ticket = encode_consent_ticket(pending, key=provider._ticket_key)
    pending.ticket = ticket
    assert provider.get_pending(ticket) is not None
    tampered = ticket[:-2] + ("A" if ticket[-2] != "A" else "B") + ticket[-1]
    assert provider.get_pending(tampered) is None
    redirect, err = provider.complete_consent(
        tx_id=ticket,
        csrf="",
        password=_PASSWORD,
        deny=False,
    )
    assert err == ""
    assert redirect is not None and "code=" in redirect
    redirect2, err2 = provider.complete_consent(
        tx_id=ticket,
        csrf="",
        password=_PASSWORD,
        deny=False,
    )
    assert err2 == ""
    assert redirect2 == redirect


def _issue_tokens(client: TestClient) -> tuple[str, str, str, str]:
    created = _register(client)
    assert created.status_code == 201
    client_id = created.json()["client_id"]
    client_secret = created.json()["client_secret"]
    verifier, challenge = _pkce()
    authorize = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": _REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "persist",
            "resource": f"{_ORIGIN}/mcp",
        },
        follow_redirects=False,
    )
    assert authorize.status_code == 302
    tx = parse_qs(urlparse(authorize.headers["location"]).query)["tx"][0]
    page = client.get(f"/consent?tx={tx}")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)
    assert csrf is not None
    allowed = client.post(
        "/consent",
        data={"tx": tx, "csrf": csrf.group(1), "password": _PASSWORD, "action": "allow"},
        follow_redirects=False,
    )
    assert allowed.status_code == 200
    code = parse_qs(urlparse(_continue_url(allowed)).query)["code"][0]
    token_resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _REDIRECT,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": verifier,
        },
    )
    assert token_resp.status_code == 200
    body = token_resp.json()
    return client_id, client_secret, body["access_token"], body["refresh_token"]


def test_dcr_client_survives_process_reload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = tmp_path / "clients.json"
    monkeypatch.setenv("MCP_PI_OAUTH_CLIENTS_PATH", str(store))
    cfg = load_settings(env=_oauth_env(tmp_path))
    app1 = build_server(cfg).streamable_http_app()
    with TestClient(app1) as client:
        created = _register(client)
        assert created.status_code == 201
        client_id = created.json()["client_id"]
    assert store.is_file()

    app2 = build_server(cfg).streamable_http_app()
    with TestClient(app2) as client:
        _verifier, challenge = _pkce()
        authorize = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "persist",
                "resource": f"{_ORIGIN}/mcp",
            },
            follow_redirects=False,
        )
        assert authorize.status_code == 302
        assert "/consent?tx=" in authorize.headers["location"]


def test_tokens_survive_process_reload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = tmp_path / "clients.json"
    monkeypatch.setenv("MCP_PI_OAUTH_CLIENTS_PATH", str(store))
    cfg = load_settings(env=_oauth_env(tmp_path))
    app1 = build_server(cfg).streamable_http_app()
    with TestClient(app1) as client:
        client_id, client_secret, access, refresh = _issue_tokens(client)
        init = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"},
                },
            },
            headers=_mcp_headers(access),
        )
        assert init.status_code == 200

    state = json.loads(store.read_text(encoding="utf-8"))
    assert state["version"] == 2
    assert state["access_tokens"]
    assert state["refresh_tokens"]

    app2 = build_server(cfg).streamable_http_app()
    with TestClient(app2) as client:
        init = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"},
                },
            },
            headers=_mcp_headers(access),
        )
        assert init.status_code == 200
        health = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "health", "arguments": {}},
            },
            headers=_mcp_headers(access),
        )
        assert health.status_code == 200
        body = health.json()
        assert body["result"]["structuredContent"]["service"] == "mcp-pi"

        rotated = client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        assert rotated.status_code == 200
        assert rotated.json()["access_token"]
        assert rotated.json()["access_token"] != access


def test_oauth_state_v1_list_still_loads_clients(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = tmp_path / "clients.json"
    monkeypatch.setenv("MCP_PI_OAUTH_CLIENTS_PATH", str(store))
    cfg = load_settings(env=_oauth_env(tmp_path))
    app1 = build_server(cfg).streamable_http_app()
    with TestClient(app1) as client:
        created = _register(client)
        assert created.status_code == 201
        client_id = created.json()["client_id"]
    v2 = json.loads(store.read_text(encoding="utf-8"))
    store.write_text(json.dumps(v2["clients"]), encoding="utf-8")
    app2 = build_server(cfg).streamable_http_app()
    with TestClient(app2) as client:
        _verifier, challenge = _pkce()
        authorize = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": f"{_ORIGIN}/mcp",
            },
            follow_redirects=False,
        )
        assert authorize.status_code == 302
        assert "/consent?tx=" in authorize.headers["location"]


def _provider() -> object:
    from mcp_pi.oauth import OwnerPasswordOAuthProvider
    from mcp_pi.settings import DEFAULT_OAUTH_REDIRECT_HOSTS

    return OwnerPasswordOAuthProvider(
        issuer=_ORIGIN,
        resource=f"{_ORIGIN}/mcp",
        owner_password=_PASSWORD,
        redirect_hosts=DEFAULT_OAUTH_REDIRECT_HOSTS,
    )


def _dcr_client(client_id: str, *, issued_at: int) -> object:
    from mcp.shared.auth import OAuthClientInformationFull

    return OAuthClientInformationFull.model_validate(
        {
            "client_id": client_id,
            "client_secret": "secret-secret-secret",
            "redirect_uris": [_REDIRECT],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
            "client_name": client_id,
            "client_id_issued_at": issued_at,
        }
    )


def test_corrupt_oauth_state_is_quarantined_not_wiped(tmp_path: Path) -> None:
    from mcp_pi.oauth import OwnerPasswordOAuthProvider
    from mcp_pi.settings import DEFAULT_OAUTH_REDIRECT_HOSTS

    store = tmp_path / ".oauth-clients.json"
    original = "{not-json"
    store.write_text(original, encoding="utf-8")
    with pytest.raises(RuntimeError, match="corrupt"):
        OwnerPasswordOAuthProvider(
            issuer=_ORIGIN,
            resource=f"{_ORIGIN}/mcp",
            owner_password=_PASSWORD,
            redirect_hosts=DEFAULT_OAUTH_REDIRECT_HOSTS,
        )
    assert store.read_text(encoding="utf-8") == original
    quarantined = list(tmp_path.glob(".oauth-clients.json.corrupt-*"))
    assert quarantined


def test_unsupported_oauth_state_version_fails_closed(tmp_path: Path) -> None:
    from mcp_pi.oauth import OwnerPasswordOAuthProvider
    from mcp_pi.settings import DEFAULT_OAUTH_REDIRECT_HOSTS

    store = tmp_path / ".oauth-clients.json"
    payload = json.dumps({"version": 99, "clients": []})
    store.write_text(payload, encoding="utf-8")
    with pytest.raises(RuntimeError, match="unsupported"):
        OwnerPasswordOAuthProvider(
            issuer=_ORIGIN,
            resource=f"{_ORIGIN}/mcp",
            owner_password=_PASSWORD,
            redirect_hosts=DEFAULT_OAUTH_REDIRECT_HOSTS,
        )
    assert store.read_text(encoding="utf-8") == payload


def test_consent_ticket_key_is_not_password_derived(tmp_path: Path) -> None:
    provider = _provider()
    derived = hashlib.sha256(b"mcp-pi-consent-v1|" + _PASSWORD.encode("utf-8")).digest()
    assert provider._ticket_key != derived
    key_path = tmp_path / "consent-ticket.key"
    assert key_path.is_file()
    assert key_path.stat().st_mode & 0o777 == 0o600
    assert key_path.read_bytes()[:32] == provider._ticket_key
    again = _provider()
    assert again._ticket_key == provider._ticket_key


def test_issue_tokens_rolls_back_when_persist_fails() -> None:
    from mcp.server.auth.provider import TokenError

    provider = _provider()
    client = _dcr_client("cid-persist", issued_at=1)
    provider._clients[client.client_id] = client

    def boom() -> None:
        raise OSError("disk full")

    provider._persist_state_locked = boom  # type: ignore[method-assign]
    with pytest.raises(TokenError, match="persist"):
        provider._issue_tokens_locked(client, scopes=[], resource=provider.resource)
    assert provider._access_tokens == {}
    assert provider._refresh_tokens == {}


def test_dcr_evicts_oldest_idle_client(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from mcp.server.auth.provider import RegistrationError
    from mcp_pi import oauth as oauth_mod

    monkeypatch.setattr(oauth_mod, "MAX_CLIENTS", 2)
    provider = _provider()
    first = _dcr_client("idle-old", issued_at=1)
    second = _dcr_client("idle-new", issued_at=2)
    third = _dcr_client("idle-third", issued_at=3)
    asyncio.run(provider.register_client(first))
    asyncio.run(provider.register_client(second))
    asyncio.run(provider.register_client(third))
    assert "idle-old" not in provider._clients
    assert "idle-new" in provider._clients
    assert "idle-third" in provider._clients

    live_a = _dcr_client("live-a", issued_at=4)
    live_b = _dcr_client("live-b", issued_at=5)
    provider._clients.clear()
    asyncio.run(provider.register_client(live_a))
    asyncio.run(provider.register_client(live_b))
    provider._issue_tokens_locked(live_a, scopes=[], resource=provider.resource)
    provider._issue_tokens_locked(live_b, scopes=[], resource=provider.resource)
    with pytest.raises(RegistrationError, match="limit"):
        asyncio.run(provider.register_client(_dcr_client("live-c", issued_at=6)))


def test_consent_failures_are_per_client_not_global(tmp_path: Path) -> None:
    cfg = load_settings(env=_oauth_env(tmp_path))
    app = build_server(cfg).streamable_http_app()

    def start_consent(http) -> tuple[str, str]:
        created = _register(http)
        assert created.status_code == 201
        _verifier, challenge = _pkce()
        authorize = http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": created.json()["client_id"],
                "redirect_uri": _REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "rate",
                "resource": f"{_ORIGIN}/mcp",
            },
            follow_redirects=False,
        )
        tx = parse_qs(urlparse(authorize.headers["location"]).query)["tx"][0]
        page = http.get(f"/consent?tx={tx}")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)
        assert csrf is not None
        return tx, csrf.group(1)

    with TestClient(app) as http:
        tx_a, csrf_a = start_consent(http)
        statuses = []
        for _ in range(10):
            response = http.post(
                "/consent",
                data={"tx": tx_a, "csrf": csrf_a, "password": "wrong-password-xx", "action": "allow"},
                follow_redirects=False,
            )
            statuses.append(response.status_code)
        assert 401 in statuses
        locked = http.post(
            "/consent",
            data={"tx": tx_a, "csrf": csrf_a, "password": _PASSWORD, "action": "allow"},
            follow_redirects=False,
        )
        assert locked.status_code == 429

        tx_b, csrf_b = start_consent(http)
        good = http.post(
            "/consent",
            data={"tx": tx_b, "csrf": csrf_b, "password": _PASSWORD, "action": "allow"},
            follow_redirects=False,
        )
        assert good.status_code == 200
        assert "code=" in _continue_url(good)
