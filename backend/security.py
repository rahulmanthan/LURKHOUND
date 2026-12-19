"""
Operator authentication for the LurkHound API
=============================================
LurkHound holds sensitive results (attack paths, privileged accounts, scan
history), so EVERY HTTP and WebSocket route requires an operator access token.
The check runs as ASGI middleware in front of the whole app, so a new endpoint is
protected by default ("fail closed") rather than relying on each route to opt in.

The token comes from LURKHOUND_API_TOKEN, or is generated once and stored in
data/api_token (readable only by the current user). The browser exchanges it once
for an HttpOnly, SameSite=Strict cookie; scripts can send `Authorization: Bearer <token>`.
"""
import hmac
import json
import logging
import os
import re
import secrets
import stat
import threading
import time
from typing import Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

COOKIE_NAME = "lh_auth"
COOKIE_MAX_AGE = 12 * 60 * 60            # 12 hours
TOKEN_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "api_token")

# Routes that must work before the operator has logged in.
PUBLIC_PATHS = frozenset({"/health", "/api/auth/login", "/api/auth/status", "/api/auth/logout"})

LOGIN_WINDOW_S = 300
LOGIN_MAX_FAILURES = 10

_token_lock = threading.Lock()
_token_cache: Optional[str] = None
_token_generated = False


def get_api_token() -> str:
    """The operator token: env var first, else data/api_token (created on first use)."""
    global _token_cache, _token_generated
    env = os.getenv("LURKHOUND_API_TOKEN", "").strip()
    if env:
        return env
    with _token_lock:
        if _token_cache:
            return _token_cache
        path = os.path.normpath(TOKEN_FILE)
        try:
            with open(path, encoding="utf-8") as fh:
                tok = fh.read().strip()
            if len(tok) >= 24:
                _token_cache = tok
                return tok
        except FileNotFoundError:
            pass
        tok = secrets.token_urlsafe(32)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(tok)
        _token_cache, _token_generated = tok, True
        return tok


def token_source() -> str:
    return "LURKHOUND_API_TOKEN" if os.getenv("LURKHOUND_API_TOKEN", "").strip() else os.path.normpath(TOKEN_FILE)


def token_matches(candidate: Optional[str]) -> bool:
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), get_api_token().encode("utf-8"))


def _parse_cookies(header: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in header.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def credentials_from_headers(headers: Iterable[Tuple[bytes, bytes]]) -> Optional[str]:
    """Token from `Authorization: Bearer …` or the lh_auth cookie."""
    auth = cookie = None
    for k, v in headers:
        name = k.decode("latin-1").lower()
        if name == "authorization":
            auth = v.decode("latin-1")
        elif name == "cookie":
            cookie = v.decode("latin-1")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip()
    if cookie:
        return _parse_cookies(cookie).get(COOKIE_NAME)
    return None


class OperatorAuthMiddleware:
    """Pure ASGI middleware: rejects unauthenticated HTTP requests (401) and WebSockets (close 1008)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = scope.get("type")
        if kind not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        if kind == "http" and (scope.get("method") == "OPTIONS" or path in PUBLIC_PATHS):
            return await self.app(scope, receive, send)
        if token_matches(credentials_from_headers(scope.get("headers", []))):
            return await self.app(scope, receive, send)

        if kind == "websocket":
            await send({"type": "websocket.close", "code": 1008, "reason": "Access token required"})
            return
        body = json.dumps({"detail": "Access token required. Log in to LurkHound first.",
                           "code": "operator_auth_required"}).encode()
        await send({"type": "http.response.start", "status": 401, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
            (b"www-authenticate", b'Bearer realm="lurkhound"'), (b"cache-control", b"no-store")]})
        await send({"type": "http.response.body", "body": body})


class LoginLimiter:
    """Simple per-client brake on failed login attempts."""

    def __init__(self, window_s: int = LOGIN_WINDOW_S, max_failures: int = LOGIN_MAX_FAILURES):
        self.window_s, self.max_failures = window_s, max_failures
        self._fails: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, client: str) -> bool:
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._fails.get(client, []) if now - t < self.window_s]
            self._fails[client] = recent
            return len(recent) >= self.max_failures

    def failed(self, client: str) -> None:
        with self._lock:
            self._fails.setdefault(client, []).append(time.monotonic())

    def succeeded(self, client: str) -> None:
        with self._lock:
            self._fails.pop(client, None)


_SESSION_RE = re.compile(r"\b[0-9a-f]{64}\b")


class RedactSessionIds(logging.Filter):
    """Session ids appear in URLs; keep them out of access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.args:
                record.args = tuple(_SESSION_RE.sub("<session>", a) if isinstance(a, str) else a
                                    for a in (record.args if isinstance(record.args, tuple) else (record.args,)))
            if isinstance(record.msg, str):
                record.msg = _SESSION_RE.sub("<session>", record.msg)
        except Exception:
            pass
        return True


def install_log_redaction() -> None:
    for name in ("uvicorn.access", "uvicorn.error", "httpx", ""):
        lg = logging.getLogger(name)
        for target in [lg, *lg.handlers]:
            if not any(isinstance(f, RedactSessionIds) for f in target.filters):
                target.addFilter(RedactSessionIds())
