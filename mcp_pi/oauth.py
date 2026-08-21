"""OAuth 2.1 authorization server for single-user mcp-pi.

DCR clients, access tokens, and refresh tokens persist under
``/workspace/.oauth-clients.json`` so a container recreate keeps ChatGPT's
stored client_id and Bearer session. Authorization codes and pending consent
rows stay in memory (one-time, short TTL).

PKCE S256 verification is performed by the MCP SDK token handler; this
provider only stores ``code_challenge`` on AuthorizationCode objects.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import secrets
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from .settings import Settings

logger = logging.getLogger(__name__)

MAX_CLIENTS = 256
MAX_TOKENS = 256
AUTH_CODE_TTL_SECONDS = 300
ACCESS_TOKEN_TTL_SECONDS = 3600
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600
CONSENT_TX_TTL_SECONDS = 600
CONSENT_FAILURE_LIMIT = 10
CONSENT_GLOBAL_FAILURE_LIMIT = 50
CONSENT_FAILURE_WINDOW_SECONDS = 15 * 60
REGISTER_LIMIT = 30
REGISTER_WINDOW_SECONDS = 15 * 60
MAX_PENDING_TX = 256
CONSENT_PATH = "/consent"
_TICKET_VERSION = 1
_STATE_VERSION = 2
_SUPPORTED_STATE_VERSIONS = frozenset({1, 2})
_DEFAULT_CLIENTS_PATH = "/workspace/.oauth-clients.json"
_TICKET_KEY_NAME = "consent-ticket.key"


def _clients_path() -> Path:
    return Path(os.environ.get("MCP_PI_OAUTH_CLIENTS_PATH") or _DEFAULT_CLIENTS_PATH)


def _consent_ticket_key_path() -> Path:
    return _clients_path().parent / _TICKET_KEY_NAME


def _load_or_create_ticket_key() -> bytes:
    """Independent HMAC key for consent tickets (not derived from the owner password)."""
    path = _consent_ticket_key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raw = b""
    except OSError as exc:
        raise RuntimeError(f"unable to read consent ticket key: {path}") from exc
    if len(raw) >= 32:
        return raw[:32]
    if raw:
        raise RuntimeError(f"consent ticket key is truncated: {path}")
    key = secrets.token_bytes(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError:
        existing = path.read_bytes()
        if len(existing) >= 32:
            return existing[:32]
        raise RuntimeError(f"consent ticket key is truncated: {path}") from None
    except OSError as exc:
        raise RuntimeError(f"unable to create consent ticket key: {path}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        try:
            path.unlink()
        except OSError:
            pass
        raise RuntimeError(f"unable to write consent ticket key: {path}") from exc
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def _quarantine_corrupt_state(path: Path) -> None:
    dest = path.with_name(f"{path.name}.corrupt-{int(time.time())}")
    try:
        shutil.copy2(path, dest)
        logger.error("event=oauth_state_corrupt path=%s quarantined=%s", path, dest)
    except OSError:
        logger.error("event=oauth_state_corrupt path=%s quarantine_failed=1", path)


def _client_issued_at(client: OAuthClientInformationFull) -> float:
    issued = getattr(client, "client_id_issued_at", None)
    if issued is None:
        return 0.0
    try:
        return float(issued)
    except (TypeError, ValueError):
        return 0.0


def _dump_access_token(token: AccessToken) -> dict[str, Any]:
    data = token.model_dump(mode="json")
    data.pop("claims", None)
    return data


def _dump_refresh_token(token: RefreshToken) -> dict[str, Any]:
    return token.model_dump(mode="json")


def _load_access_token(item: object, *, now: float) -> AccessToken | None:
    if not isinstance(item, dict):
        return None
    try:
        token = AccessToken.model_validate(item)
    except Exception:
        return None
    if token.expires_at is not None and token.expires_at < now:
        return None
    return token


def _load_refresh_token(item: object, *, now: float) -> RefreshToken | None:
    if not isinstance(item, dict):
        return None
    try:
        token = RefreshToken.model_validate(item)
    except Exception:
        return None
    if token.expires_at is not None and token.expires_at < now:
        return None
    return token


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def encode_consent_ticket(pending: _PendingConsent, *, key: bytes) -> str:
    """Sign consent state so POST still works after a process restart."""
    payload = {
        "v": _TICKET_VERSION,
        "tx": pending.tx_id,
        "csrf": pending.csrf,
        "cid": pending.client_id,
        "cn": pending.client_name,
        "ru": pending.redirect_uri,
        "rue": pending.redirect_uri_provided_explicitly,
        "cc": pending.code_challenge,
        "st": pending.state,
        "rs": pending.resource,
        "sc": pending.scopes,
        "iat": int(pending.created_at),
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
    sig = hmac.new(key, body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64url_encode(sig)}"


def decode_consent_ticket(token: str, *, key: bytes, now: float | None = None) -> _PendingConsent | None:
    if not token or token.count(".") != 1:
        return None
    body, sig_s = token.split(".", 1)
    try:
        sig = _b64url_decode(sig_s)
        expected = hmac.new(key, body.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_b64url_decode(body))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("v") != _TICKET_VERSION:
        return None
    now = time.time() if now is None else now
    try:
        created = float(payload["iat"])
        if now - created > CONSENT_TX_TTL_SECONDS:
            return None
        return _PendingConsent(
            tx_id=str(payload["tx"]),
            csrf=str(payload["csrf"]),
            client_id=str(payload["cid"]),
            client_name=payload.get("cn"),
            redirect_uri=str(payload["ru"]),
            redirect_uri_provided_explicitly=bool(payload["rue"]),
            code_challenge=str(payload["cc"]),
            state=payload.get("st"),
            resource=str(payload["rs"]),
            scopes=[str(s) for s in (payload.get("sc") or [])],
            created_at=created,
            ticket=token,
        )
    except (KeyError, TypeError, ValueError):
        return None


def tx_from_request(request: Request, form: Any) -> str:
    """Recover tx from form, query string, or Referer (POST-to-GET fallbacks)."""
    tx = str(form.get("tx") or "")
    if tx:
        return tx
    tx = str(request.query_params.get("tx") or "")
    if tx:
        return tx
    referer = request.headers.get("referer") or request.headers.get("referrer") or ""
    if not referer:
        return ""
    found = parse_qs(urlparse(referer).query).get("tx") or []
    return str(found[0]) if found else ""


def normalize_resource_url(url: str) -> str:
    """Compare resource URLs without trailing-slash ambiguity."""
    return str(url).rstrip("/")


def is_loopback_hostname(hostname: str) -> bool:
    host = hostname.lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def redirect_host_allowed(hostname: str | None, allow_suffixes: tuple[str, ...]) -> bool:
    if not hostname:
        return False
    host = hostname.lower().rstrip(".")
    for suffix in allow_suffixes:
        needle = suffix.lower().rstrip(".")
        if host == needle or host.endswith("." + needle):
            return True
    return False


def validate_redirect_uri(uri: str, *, allow_suffixes: tuple[str, ...]) -> None:
    """Raise RegistrationError if redirect URI is not allowed."""
    parsed = urlparse(uri)
    if parsed.fragment:
        raise RegistrationError(
            error="invalid_redirect_uri",
            error_description="redirect_uri must not contain a fragment",
        )
    if parsed.scheme not in ("https", "http"):
        raise RegistrationError(
            error="invalid_redirect_uri",
            error_description="redirect_uri scheme must be https (or http for loopback)",
        )
    hostname = parsed.hostname
    if hostname is None:
        raise RegistrationError(
            error="invalid_redirect_uri",
            error_description="redirect_uri host is required",
        )
    loopback = is_loopback_hostname(hostname)
    if parsed.scheme == "http" and not loopback:
        raise RegistrationError(
            error="invalid_redirect_uri",
            error_description="http redirect_uri is only allowed for loopback hosts",
        )
    if not redirect_host_allowed(hostname, allow_suffixes):
        raise RegistrationError(
            error="invalid_redirect_uri",
            error_description="redirect_uri host is not on the allowlist",
        )


@dataclass
class _PendingConsent:
    tx_id: str
    csrf: str
    client_id: str
    client_name: str | None
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    code_challenge: str
    state: str | None
    resource: str
    scopes: list[str]
    created_at: float
    ticket: str = ""


class OwnerPasswordOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """Single-user AS with owner-password consent and a gitignored state file."""

    def __init__(
        self,
        *,
        issuer: str,
        resource: str,
        owner_password: str,
        redirect_hosts: tuple[str, ...],
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.resource = normalize_resource_url(resource)
        self._owner_password = owner_password
        self.redirect_hosts = redirect_hosts
        self._lock = threading.RLock()
        self._clients: dict[str, OAuthClientInformationFull] = {}
        self._pending: dict[str, _PendingConsent] = {}
        self._auth_codes: dict[str, AuthorizationCode] = {}
        self._access_tokens: dict[str, AccessToken] = {}
        self._refresh_tokens: dict[str, RefreshToken] = {}
        self._access_to_refresh: dict[str, str] = {}
        self._refresh_to_access: dict[str, str] = {}
        self._consent_failures: list[float] = []
        self._consent_failures_tx: dict[str, list[float]] = {}
        self._consent_failures_client: dict[str, list[float]] = {}
        self._register_times: list[float] = []
        self._used_tx: dict[str, float] = {}
        self._completed_redirects: dict[str, tuple[str, float]] = {}
        self._ticket_key = _load_or_create_ticket_key()
        self._load_state_locked()
        if _clients_path().is_file():
            self._persist_state_locked()

    def _purge_expired_locked(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        expired_pending = [k for k, v in self._pending.items() if now - v.created_at > CONSENT_TX_TTL_SECONDS]
        for key in expired_pending:
            del self._pending[key]
        self._used_tx = {k: t for k, t in self._used_tx.items() if now - t <= CONSENT_TX_TTL_SECONDS}
        self._completed_redirects = {
            k: v for k, v in self._completed_redirects.items() if now - v[1] <= CONSENT_TX_TTL_SECONDS
        }
        expired_codes = [k for k, v in self._auth_codes.items() if v.expires_at < now]
        for key in expired_codes:
            del self._auth_codes[key]
        expired_access = [
            k
            for k, v in self._access_tokens.items()
            if v.expires_at is not None and v.expires_at < now
        ]
        for key in expired_access:
            self._forget_access_locked(key)
        expired_refresh = [
            k
            for k, v in self._refresh_tokens.items()
            if v.expires_at is not None and v.expires_at < now
        ]
        for key in expired_refresh:
            self._forget_refresh_locked(key)
        return bool(expired_access or expired_refresh)

    def _forget_access_locked(self, token: str) -> None:
        self._access_tokens.pop(token, None)
        refresh = self._access_to_refresh.pop(token, None)
        if refresh:
            self._refresh_to_access.pop(refresh, None)

    def _forget_refresh_locked(self, token: str) -> None:
        self._refresh_tokens.pop(token, None)
        access = self._refresh_to_access.pop(token, None)
        if access:
            self._access_to_refresh.pop(access, None)

    @staticmethod
    def _digest_eq(left: str, right: str) -> bool:
        # Hash first so compare_digest is constant-time even when lengths differ.
        a = hashlib.sha256(left.encode("utf-8")).digest()
        b = hashlib.sha256(right.encode("utf-8")).digest()
        return hmac.compare_digest(a, b)

    def _password_matches(self, provided: str) -> bool:
        return self._digest_eq(self._owner_password, provided or "")

    def _load_state_locked(self) -> None:
        path = _clients_path()
        if not path.is_file():
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            _quarantine_corrupt_state(path)
            raise RuntimeError(f"oauth state file is corrupt (left in place): {path}") from exc
        except OSError as exc:
            raise RuntimeError(f"unable to read oauth state: {path}") from exc

        clients_raw: list[Any] = []
        access_raw: list[Any] = []
        refresh_raw: list[Any] = []
        mapping_raw: dict[str, Any] = {}
        if isinstance(raw, list):
            clients_raw = raw
        elif isinstance(raw, dict):
            version = raw.get("version", _STATE_VERSION)
            if version not in _SUPPORTED_STATE_VERSIONS:
                _quarantine_corrupt_state(path)
                raise RuntimeError(f"unsupported oauth state version {version!r}: {path}")
            clients_raw = raw.get("clients") or []
            access_raw = raw.get("access_tokens") or []
            refresh_raw = raw.get("refresh_tokens") or []
            mapping_raw = raw.get("access_to_refresh") or {}
        else:
            _quarantine_corrupt_state(path)
            raise RuntimeError(f"oauth state file has an invalid top-level type: {path}")

        now = time.time()
        if isinstance(clients_raw, list):
            for item in clients_raw:
                if len(self._clients) >= MAX_CLIENTS:
                    logger.warning("event=oauth_state_clients_capped max=%s", MAX_CLIENTS)
                    break
                try:
                    client = OAuthClientInformationFull.model_validate(item)
                except Exception:
                    continue
                self._clients[client.client_id] = client
        if isinstance(access_raw, list):
            for item in access_raw:
                if len(self._access_tokens) >= MAX_TOKENS:
                    logger.warning("event=oauth_state_access_capped max=%s", MAX_TOKENS)
                    break
                token = _load_access_token(item, now=now)
                if token is None:
                    continue
                if token.client_id not in self._clients:
                    continue
                self._access_tokens[token.token] = token
        if isinstance(refresh_raw, list):
            for item in refresh_raw:
                if len(self._refresh_tokens) >= MAX_TOKENS:
                    logger.warning("event=oauth_state_refresh_capped max=%s", MAX_TOKENS)
                    break
                token = _load_refresh_token(item, now=now)
                if token is None:
                    continue
                if token.client_id not in self._clients:
                    continue
                self._refresh_tokens[token.token] = token
        if isinstance(mapping_raw, dict):
            for access, refresh in mapping_raw.items():
                if not isinstance(access, str) or not isinstance(refresh, str):
                    continue
                if access not in self._access_tokens or refresh not in self._refresh_tokens:
                    continue
                self._access_to_refresh[access] = refresh
                self._refresh_to_access[refresh] = access
        logger.info(
            "event=oauth_state_loaded clients=%s access=%s refresh=%s",
            len(self._clients),
            len(self._access_tokens),
            len(self._refresh_tokens),
        )

    def _persist_state_locked(self) -> None:
        path = _clients_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": _STATE_VERSION,
            "clients": [client.model_dump(mode="json") for client in self._clients.values()],
            "access_tokens": [_dump_access_token(token) for token in self._access_tokens.values()],
            "refresh_tokens": [_dump_refresh_token(token) for token in self._refresh_tokens.values()],
            "access_to_refresh": dict(self._access_to_refresh),
        }
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        tmp.chmod(0o600)
        tmp.replace(path)

    def _persist_purge_locked(self) -> None:
        try:
            self._persist_state_locked()
        except OSError:
            logger.warning("event=oauth_state_persist_failed path=%s", _clients_path())

    def _completed_redirect_locked(self, tx: str, now: float) -> str | None:
        decoded = decode_consent_ticket(tx, key=self._ticket_key, now=now)
        inner = decoded.tx_id if decoded is not None else tx
        item = self._completed_redirects.get(inner)
        if item is None:
            return None
        url, ts = item
        if now - ts > CONSENT_TX_TTL_SECONDS:
            self._completed_redirects.pop(inner, None)
            return None
        return url

    def completed_redirect(self, tx: str) -> str | None:
        with self._lock:
            self._purge_expired_locked()
            return self._completed_redirect_locked(tx, time.time())

    def _prune_failure_times(self, times: list[float], now: float) -> list[float]:
        cutoff = now - CONSENT_FAILURE_WINDOW_SECONDS
        return [stamp for stamp in times if stamp >= cutoff]

    def _record_consent_failure_locked(self, *, tx_id: str, client_id: str) -> None:
        now = time.time()
        self._consent_failures = self._prune_failure_times(self._consent_failures, now)
        self._consent_failures.append(now)
        if tx_id:
            bucket = self._prune_failure_times(self._consent_failures_tx.get(tx_id, []), now)
            bucket.append(now)
            self._consent_failures_tx[tx_id] = bucket
        if client_id:
            bucket = self._prune_failure_times(self._consent_failures_client.get(client_id, []), now)
            bucket.append(now)
            self._consent_failures_client[client_id] = bucket

    def _consent_limited_locked(self, *, tx_id: str, client_id: str, now: float) -> bool:
        if tx_id:
            tx_times = self._prune_failure_times(self._consent_failures_tx.get(tx_id, []), now)
            self._consent_failures_tx[tx_id] = tx_times
            if len(tx_times) >= CONSENT_FAILURE_LIMIT:
                return True
        if client_id:
            client_times = self._prune_failure_times(self._consent_failures_client.get(client_id, []), now)
            self._consent_failures_client[client_id] = client_times
            if len(client_times) >= CONSENT_FAILURE_LIMIT:
                return True
        global_times = self._prune_failure_times(self._consent_failures, now)
        self._consent_failures = global_times
        return len(global_times) >= CONSENT_GLOBAL_FAILURE_LIMIT

    def consent_rate_limited(self) -> bool:
        with self._lock:
            now = time.time()
            self._consent_failures = self._prune_failure_times(self._consent_failures, now)
            return len(self._consent_failures) >= CONSENT_GLOBAL_FAILURE_LIMIT

    def _client_has_live_tokens_locked(self, client_id: str) -> bool:
        if any(token.client_id == client_id for token in self._access_tokens.values()):
            return True
        if any(token.client_id == client_id for token in self._refresh_tokens.values()):
            return True
        return False

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._lock:
            return self._clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        with self._lock:
            self._purge_expired_locked()
            now = time.time()
            cutoff = now - REGISTER_WINDOW_SECONDS
            self._register_times = [t for t in self._register_times if t >= cutoff]
            if len(self._register_times) >= REGISTER_LIMIT:
                raise RegistrationError(
                    error="invalid_client_metadata",
                    error_description="client registration rate limit reached",
                )
            for uri in client_info.redirect_uris:
                validate_redirect_uri(str(uri), allow_suffixes=self.redirect_hosts)
            evicted: tuple[str, OAuthClientInformationFull] | None = None
            if len(self._clients) >= MAX_CLIENTS:
                idle = [
                    cid for cid in self._clients if not self._client_has_live_tokens_locked(cid)
                ]
                if not idle:
                    raise RegistrationError(
                        error="invalid_client_metadata",
                        error_description="client registration limit reached",
                    )
                oldest = min(idle, key=lambda cid: _client_issued_at(self._clients[cid]))
                evicted = (oldest, self._clients.pop(oldest))
            self._clients[client_info.client_id] = client_info
            self._register_times.append(time.time())
            try:
                self._persist_state_locked()
            except OSError as exc:
                self._clients.pop(client_info.client_id, None)
                if evicted is not None:
                    self._clients[evicted[0]] = evicted[1]
                if self._register_times:
                    self._register_times.pop()
                logger.warning("event=oauth_state_persist_failed path=%s", _clients_path())
                raise RegistrationError(
                    error="invalid_client_metadata",
                    error_description="could not persist client registration",
                ) from exc

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        redirect_uri = str(params.redirect_uri)
        try:
            validate_redirect_uri(redirect_uri, allow_suffixes=self.redirect_hosts)
        except RegistrationError as exc:
            raise AuthorizeError(error="invalid_request", error_description=exc.error_description) from exc

        if params.resource is not None:
            if normalize_resource_url(params.resource) != self.resource:
                raise AuthorizeError(
                    error="invalid_request",
                    error_description="resource does not match this MCP server",
                )
            resource = self.resource
        else:
            resource = self.resource

        tx_id = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        pending = _PendingConsent(
            tx_id=tx_id,
            csrf=csrf,
            client_id=client.client_id,
            client_name=client.client_name,
            redirect_uri=redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            code_challenge=params.code_challenge,
            state=params.state,
            resource=resource,
            scopes=list(params.scopes or []),
            created_at=time.time(),
        )
        pending.ticket = encode_consent_ticket(pending, key=self._ticket_key)
        with self._lock:
            self._purge_expired_locked()
            if len(self._pending) >= MAX_PENDING_TX:
                oldest = min(self._pending.values(), key=lambda item: item.created_at)
                self._pending.pop(oldest.tx_id, None)
            self._pending[tx_id] = pending
        return f"{self.issuer}{CONSENT_PATH}?tx={pending.ticket}"

    def _lookup_pending_locked(self, tx: str) -> _PendingConsent | None:
        if not tx:
            return None
        now = time.time()
        decoded = decode_consent_ticket(tx, key=self._ticket_key, now=now)
        inner_id = decoded.tx_id if decoded is not None else tx
        if inner_id in self._used_tx:
            return None
        mem = self._pending.get(inner_id)
        if mem is not None:
            if now - mem.created_at > CONSENT_TX_TTL_SECONDS:
                self._pending.pop(inner_id, None)
                return None
            if not mem.ticket:
                mem.ticket = encode_consent_ticket(mem, key=self._ticket_key)
            return mem
        return decoded

    def get_pending(self, tx_id: str) -> _PendingConsent | None:
        with self._lock:
            self._purge_expired_locked()
            return self._lookup_pending_locked(tx_id)

    def complete_consent(
        self,
        *,
        tx_id: str,
        csrf: str,
        password: str,
        deny: bool = False,
    ) -> tuple[str | None, str]:
        """Validate consent POST.

        Returns ``(redirect_url, error_code)`` where ``error_code`` is empty on
        success, ``rate_limited``, ``invalid``, or ``denied``.
        """
        # Always spend a password compare to reduce timing oracles on missing tx.
        password_ok = self._password_matches(password or "")

        with self._lock:
            self._purge_expired_locked()
            now = time.time()
            pending = self._lookup_pending_locked(tx_id)
            if pending is not None and self._consent_limited_locked(
                tx_id=pending.tx_id, client_id=pending.client_id, now=now
            ):
                return None, "rate_limited"

            replay = self._completed_redirect_locked(tx_id, now)
            if pending is None and replay is not None:
                if deny:
                    return replay, "denied" if "error=" in replay else ""
                if not password_ok:
                    return None, "invalid"
                return replay, ""

            csrf_ok = bool(pending and self._digest_eq(pending.csrf, csrf or ""))
            if pending is not None and not csrf and pending.ticket:
                # Signed ticket already authenticates the request; hidden csrf
                # may be stripped by in-app browsers. Password still required.
                csrf_ok = True

            if deny:
                if pending is None or not csrf_ok:
                    return None, "invalid"
                self._pending.pop(pending.tx_id, None)
                self._used_tx[pending.tx_id] = now
                redirect = construct_redirect_uri(
                    pending.redirect_uri,
                    error="access_denied",
                    state=pending.state,
                )
                self._completed_redirects[pending.tx_id] = (redirect, now)
                return redirect, "denied"

            if pending is None or not csrf_ok:
                return None, "invalid"
            if not password_ok:
                self._record_consent_failure_locked(tx_id=pending.tx_id, client_id=pending.client_id)
                return None, "invalid"

            self._pending.pop(pending.tx_id, None)
            self._used_tx[pending.tx_id] = now
            code = secrets.token_urlsafe(32)
            auth_code = AuthorizationCode(
                code=code,
                scopes=list(pending.scopes),
                expires_at=time.time() + AUTH_CODE_TTL_SECONDS,
                client_id=pending.client_id,
                code_challenge=pending.code_challenge,
                redirect_uri=AnyUrl(pending.redirect_uri),
                redirect_uri_provided_explicitly=pending.redirect_uri_provided_explicitly,
                resource=pending.resource,
                subject="owner",
            )
            self._auth_codes[code] = auth_code
            redirect = construct_redirect_uri(
                pending.redirect_uri,
                code=code,
                state=pending.state,
            )
            self._completed_redirects[pending.tx_id] = (redirect, now)
            return redirect, ""

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self._lock:
            self._purge_expired_locked()
            code = self._auth_codes.get(authorization_code)
            if code is None or code.client_id != client.client_id:
                return None
            return code

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self._lock:
            stored = self._auth_codes.pop(authorization_code.code, None)
            if stored is None or stored.code != authorization_code.code:
                raise TokenError(error="invalid_grant", error_description="authorization code already used")
            return self._issue_tokens_locked(client, scopes=list(stored.scopes), resource=stored.resource)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        with self._lock:
            if self._purge_expired_locked():
                self._persist_purge_locked()
            token = self._refresh_tokens.get(refresh_token)
            if token is None or token.client_id != client.client_id:
                return None
            return token

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        with self._lock:
            self._purge_expired_locked()
            stored = self._refresh_tokens.get(refresh_token.token)
            if stored is None or stored.token != refresh_token.token:
                raise TokenError(error="invalid_grant", error_description="refresh token does not exist")
            requested = list(scopes) if scopes else list(stored.scopes)
            extra = [scope for scope in requested if scope not in stored.scopes]
            if extra:
                raise TokenError(
                    error="invalid_scope",
                    error_description="refresh token cannot elevate scopes",
                )
            # Rotate: drop old refresh (+ paired access).
            old_access = self._refresh_to_access.get(stored.token)
            return self._issue_tokens_locked(
                client,
                scopes=requested,
                resource=self.resource,
                retire_refresh=stored.token,
                retire_access=old_access,
            )

    def _issue_tokens_locked(
        self,
        client: OAuthClientInformationFull,
        *,
        scopes: list[str],
        resource: str | None,
        retire_refresh: str | None = None,
        retire_access: str | None = None,
    ) -> OAuthToken:
        retired_refresh = self._refresh_tokens.get(retire_refresh) if retire_refresh else None
        retired_access = self._access_tokens.get(retire_access) if retire_access else None
        if retire_refresh:
            self._forget_refresh_locked(retire_refresh)
        if retire_access:
            self._access_tokens.pop(retire_access, None)
            self._access_to_refresh.pop(retire_access, None)

        now = int(time.time())
        access_value = secrets.token_urlsafe(32)
        refresh_value = secrets.token_urlsafe(32)
        access = AccessToken(
            token=access_value,
            client_id=client.client_id,
            scopes=scopes,
            expires_at=now + ACCESS_TOKEN_TTL_SECONDS,
            resource=normalize_resource_url(resource) if resource else self.resource,
            subject="owner",
        )
        refresh = RefreshToken(
            token=refresh_value,
            client_id=client.client_id,
            scopes=scopes,
            expires_at=now + REFRESH_TOKEN_TTL_SECONDS,
            subject="owner",
        )
        self._access_tokens[access_value] = access
        self._refresh_tokens[refresh_value] = refresh
        self._access_to_refresh[access_value] = refresh_value
        self._refresh_to_access[refresh_value] = access_value
        try:
            self._persist_state_locked()
        except OSError as exc:
            self._forget_access_locked(access_value)
            self._forget_refresh_locked(refresh_value)
            if retired_refresh is not None:
                self._refresh_tokens[retired_refresh.token] = retired_refresh
            if retired_access is not None:
                self._access_tokens[retired_access.token] = retired_access
                if retired_refresh is not None:
                    self._access_to_refresh[retired_access.token] = retired_refresh.token
                    self._refresh_to_access[retired_refresh.token] = retired_access.token
            logger.warning("event=oauth_state_persist_failed path=%s", _clients_path())
            raise TokenError(
                error="temporarily_unavailable",
                error_description="could not persist tokens",
            ) from exc
        return OAuthToken(
            access_token=access_value,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SECONDS,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh_value,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        with self._lock:
            if self._purge_expired_locked():
                self._persist_purge_locked()
            access = self._access_tokens.get(token)
            if access is None:
                return None
            if access.expires_at is not None and access.expires_at < time.time():
                self._forget_access_locked(token)
                return None
            if access.resource and normalize_resource_url(access.resource) != self.resource:
                return None
            return access

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        with self._lock:
            if isinstance(token, AccessToken):
                refresh = self._access_to_refresh.get(token.token)
                self._forget_access_locked(token.token)
                if refresh:
                    self._refresh_tokens.pop(refresh, None)
                    self._refresh_to_access.pop(refresh, None)
            else:
                access = self._refresh_to_access.get(token.token)
                self._forget_refresh_locked(token.token)
                if access:
                    self._access_tokens.pop(access, None)
                    self._access_to_refresh.pop(access, None)
            self._persist_purge_locked()


def _security_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    }


def render_consent_page(
    pending: _PendingConsent,
    *,
    error: str | None = None,
) -> str:
    client_label = pending.client_name or "(unnamed client)"
    err_html = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>mcp-pi owner consent</title>
  <style>
    body {{ font-family: ui-sans-serif, system-ui, sans-serif; margin: 2rem; max-width: 36rem; }}
    label {{ display: block; margin: 1rem 0 0.25rem; }}
    input[type=password] {{ width: 100%; padding: 0.5rem; box-sizing: border-box; }}
    .meta {{ background: #f4f4f5; padding: 0.75rem; word-break: break-all; }}
    .err {{ color: #b91c1c; }}
    .actions {{ margin-top: 1.25rem; display: flex; gap: 0.75rem; }}
    button {{ padding: 0.5rem 1rem; }}
  </style>
</head>
<body>
  <h1>mcp-pi owner consent</h1>
  <p>Approve this OAuth client only if you recognize the redirect target.</p>
  <div class="meta">
    <div><strong>client_name:</strong> {html.escape(client_label)}</div>
    <div><strong>client_id:</strong> {html.escape(pending.client_id)}</div>
    <div><strong>redirect_uri:</strong> {html.escape(pending.redirect_uri)}</div>
  </div>
  {err_html}
  <form method="post" action="{html.escape(CONSENT_PATH)}?tx={html.escape(pending.ticket or pending.tx_id)}" autocomplete="off">
    <input type="hidden" name="tx" value="{html.escape(pending.ticket or pending.tx_id)}"/>
    <input type="hidden" name="csrf" value="{html.escape(pending.csrf)}"/>
    <label for="password">Owner password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required/>
    <div class="actions">
      <button type="submit" name="action" value="allow">Allow</button>
      <button type="submit" name="action" value="deny">Deny</button>
    </div>
  </form>
</body>
</html>
"""


def _consent_success_page(url: str) -> HTMLResponse:
    """Same-origin 200 after POST.

    ChatGPT's in-app browser applies CSP ``form-action 'self'`` to the
    *redirect* of a form POST. A 303 to chatgpt.com is dropped and Allow
    looks like a no-op. Finish on this origin, then navigate with a link.
    """
    safe = html.escape(url, quote=True)
    js = json.dumps(url)
    headers = _security_headers()
    headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
    )
    return HTMLResponse(
        (
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"/>"
            f"<meta http-equiv=\"refresh\" content=\"0;url={safe}\"/>"
            f"<script>location.replace({js});</script>"
            "<title>Approved</title>"
            "<style>body{font-family:ui-sans-serif,system-ui,sans-serif;margin:2rem;max-width:36rem}"
            "a.btn{display:inline-block;margin-top:1rem;padding:0.75rem 1.25rem;"
            "background:#111;color:#fff;text-decoration:none;border-radius:6px}</style>"
            "</head><body><h1>Approved</h1>"
            "<p>Return to ChatGPT to finish connecting mcp-pi.</p>"
            f"<p><a class=\"btn\" href=\"{safe}\">Continue to ChatGPT</a></p>"
            "</body></html>"
        ),
        status_code=200,
        headers=headers,
    )


def register_oauth_http_routes(server: Any, provider: OwnerPasswordOAuthProvider, settings: Settings) -> None:
    """Consent UI + extra well-known documents (not behind RequireAuth)."""
    from mcp.server.auth.routes import build_metadata
    from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
    from mcp.shared.auth import ProtectedResourceMetadata
    from pydantic import AnyHttpUrl

    assert settings.public_origin is not None
    assert settings.oauth_resource is not None

    as_metadata = build_metadata(
        AnyHttpUrl(settings.public_origin),
        None,
        ClientRegistrationOptions(enabled=True),
        RevocationOptions(enabled=True),
    )
    prm = ProtectedResourceMetadata(
        resource=AnyHttpUrl(settings.oauth_resource),
        authorization_servers=[AnyHttpUrl(settings.public_origin)],
        scopes_supported=None,
    )

    def _cors_headers() -> dict[str, str]:
        return {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "Access-Control-Allow-Headers": "*",
            "Cache-Control": "public, max-age=3600",
        }

    @server.custom_route(CONSENT_PATH, methods=["GET", "POST"])
    async def consent(request: Request) -> Response:
        if request.method == "GET":
            tx = request.query_params.get("tx", "")
            pending = provider.get_pending(tx)
            if pending is None:
                replay = provider.completed_redirect(tx)
                if replay is not None:
                    return _consent_success_page(replay)
                return HTMLResponse(
                    "<!DOCTYPE html><html><body><p>Invalid or expired consent request.</p>"
                    "<p>Return to ChatGPT and reconnect the connector so a new consent page can open.</p>"
                    "</body></html>",
                    status_code=400,
                    headers=_security_headers(),
                )
            return HTMLResponse(render_consent_page(pending), headers=_security_headers())

        if provider.consent_rate_limited():
            return HTMLResponse(
                "<!DOCTYPE html><html><body><p>Too many failed attempts. Try again later.</p></body></html>",
                status_code=429,
                headers=_security_headers(),
            )

        form = await request.form()
        tx = tx_from_request(request, form)
        csrf = str(form.get("csrf") or "")
        password = str(form.get("password") or "")
        action = str(form.get("action") or "allow")
        deny = action == "deny"
        logger.info("event=consent_post action=%s has_tx=%s has_csrf=%s", action, "yes" if tx else "no", "yes" if csrf else "no")

        redirect, err = provider.complete_consent(
            tx_id=tx,
            csrf=csrf,
            password=password,
            deny=deny,
        )
        logger.info("event=consent_post_result action=%s result=%s", action, err or "ok")
        if err == "rate_limited":
            return HTMLResponse(
                "<!DOCTYPE html><html><body><p>Too many failed attempts. Try again later.</p></body></html>",
                status_code=429,
                headers=_security_headers(),
            )
        if err == "invalid":
            pending = provider.get_pending(tx)
            if pending is None:
                return HTMLResponse(
                    "<!DOCTYPE html><html><body><p>Invalid or expired consent request.</p>"
                    "<p>Return to ChatGPT and reconnect the connector so a new consent page can open.</p>"
                    "</body></html>",
                    status_code=400,
                    headers=_security_headers(),
                )
            return HTMLResponse(
                render_consent_page(pending, error="Authorization failed."),
                status_code=401,
                headers=_security_headers(),
            )
        assert redirect is not None
        return _consent_success_page(redirect)

    async def _metadata_get(_request: Request, payload: dict[str, Any]) -> Response:
        return JSONResponse(payload, headers=_cors_headers())

    async def _metadata_options(_request: Request) -> Response:
        return Response(status_code=204, headers=_cors_headers())

    prm_payload = prm.model_dump(mode="json", exclude_none=True)
    as_payload = as_metadata.model_dump(mode="json", exclude_none=True)

    @server.custom_route("/.well-known/oauth-protected-resource", methods=["GET", "OPTIONS"])
    async def prm_root(request: Request) -> Response:
        if request.method == "OPTIONS":
            return await _metadata_options(request)
        return await _metadata_get(request, prm_payload)

    # RFC 8414 path-aware AS metadata (in addition to SDK's site-root AS metadata).
    @server.custom_route("/.well-known/oauth-authorization-server/mcp", methods=["GET", "OPTIONS"])
    async def as_path(request: Request) -> Response:
        if request.method == "OPTIONS":
            return await _metadata_options(request)
        return await _metadata_get(request, as_payload)

    # Silence unused-logger warning if nothing else logs here in some builds.
    logger.debug("oauth http routes registered issuer=%s resource=%s", provider.issuer, provider.resource)


def build_oauth_provider(settings: Settings) -> OwnerPasswordOAuthProvider:
    if not settings.oauth_enabled:
        raise RuntimeError("build_oauth_provider called while oauth disabled")
    if not settings.public_origin or not settings.oauth_resource or not settings.oauth_owner_password:
        raise RuntimeError("oauth settings incomplete")
    return OwnerPasswordOAuthProvider(
        issuer=settings.public_origin,
        resource=settings.oauth_resource,
        owner_password=settings.oauth_owner_password,
        redirect_hosts=settings.oauth_redirect_hosts,
    )
