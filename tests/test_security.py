"""Every API route requires the operator token; login, cookie, rate limit, WebSocket and log redaction."""
import logging
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from fastapi.routing import APIRoute, APIWebSocketRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

import main  # noqa: E402
import security  # noqa: E402
from conftest import AUTH, TEST_TOKEN  # noqa: E402

PUBLIC = security.PUBLIC_PATHS


def _concrete(path: str) -> str:
    """Fill path parameters with harmless dummy values."""
    return re.sub(r"\{[^}]+\}", lambda m: "1" if "id" in m.group(0) and "session" not in m.group(0) else "x" * 64, path)


def _all_routes():
    out = []
    for r in main.app.routes:
        if isinstance(r, APIRoute):
            for m in sorted(r.methods - {"HEAD"}):
                out.append((m, r.path))
        elif isinstance(r, APIWebSocketRoute):
            out.append(("WS", r.path))
        elif getattr(r, "path", None) in ("/docs", "/redoc", "/openapi.json"):
            out.append(("GET", r.path))
    return out


ROUTES = _all_routes()


def test_route_inventory_is_not_empty():
    assert len(ROUTES) > 30


@pytest.mark.parametrize("method,path", [r for r in ROUTES if r[0] != "WS" and r[1] not in PUBLIC])
def test_every_http_route_rejects_requests_without_a_token(method, path):
    c = TestClient(main.app)
    r = c.request(method, _concrete(path), json={})
    assert r.status_code == 401, f"{method} {path} answered {r.status_code} without a token"
    assert r.json()["code"] == "operator_auth_required"


@pytest.mark.parametrize("method,path", [r for r in ROUTES if r[0] != "WS" and r[1] not in PUBLIC])
def test_wrong_token_is_rejected(method, path):
    c = TestClient(main.app, headers={"Authorization": "Bearer wrong-token"})
    assert c.request(method, _concrete(path), json={}).status_code == 401


def test_routes_work_with_a_token():
    c = TestClient(main.app, headers=AUTH)
    assert c.get("/api/scans").status_code == 200
    assert c.get("/api/profiles").status_code == 200
    assert c.get("/api/mitre-techniques").status_code == 200
    assert c.get("/openapi.json").status_code == 200
    # with a token but an unknown session, the session check (not the operator check) answers
    r = c.get(f"/api/summary/{'0' * 64}")
    assert r.status_code == 401 and r.json().get("code") != "operator_auth_required"


def test_public_routes_need_no_token():
    c = TestClient(main.app)
    assert c.get("/health").status_code == 200
    assert c.get("/api/auth/status").json() == {"authenticated": False}


def test_login_sets_a_strict_httponly_cookie_and_unlocks_the_api():
    c = TestClient(main.app)
    r = c.post("/api/auth/login", json={"token": TEST_TOKEN})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and security.COOKIE_NAME in cookie
    assert c.get("/api/auth/status").json() == {"authenticated": True}
    assert c.get("/api/scans").status_code == 200
    c.post("/api/auth/logout")
    c.cookies.clear()
    assert c.get("/api/scans").status_code == 401


def test_login_rejects_bad_tokens_and_rate_limits():
    main._login_limiter = security.LoginLimiter(max_failures=3)
    c = TestClient(main.app)
    codes = [c.post("/api/auth/login", json={"token": "nope"}).status_code for _ in range(4)]
    assert codes[:3] == [401, 401, 401] and codes[3] == 429
    # even the right token is refused while blocked
    assert c.post("/api/auth/login", json={"token": TEST_TOKEN}).status_code == 429
    main._login_limiter = security.LoginLimiter()


def test_websocket_requires_a_token():
    ws_paths = [p for m, p in ROUTES if m == "WS"]
    assert ws_paths, "expected the /ws/enumerate route"
    c = TestClient(main.app)
    for p in ws_paths:
        with pytest.raises(WebSocketDisconnect) as exc:
            with c.websocket_connect(p) as ws:
                ws.receive_json()
        assert exc.value.code == 1008


def test_websocket_accepts_the_cookie():
    c = TestClient(main.app)
    c.cookies.set(security.COOKIE_NAME, TEST_TOKEN)
    with c.websocket_connect("/ws/enumerate") as ws:
        ws.send_json({"dc_ip": "127.0.0.1"})          # loopback is refused by the SSRF guard
        msg = ws.receive_json()
        assert msg["stage"] == "error"


def test_token_compare_is_exact():
    assert security.token_matches(TEST_TOKEN)
    assert not security.token_matches(TEST_TOKEN + "x")
    assert not security.token_matches("")
    assert not security.token_matches(None)


def test_generated_token_file_is_private(tmp_path, monkeypatch):
    monkeypatch.delenv("LURKHOUND_API_TOKEN")
    monkeypatch.setattr(security, "TOKEN_FILE", str(tmp_path / "api_token"))
    monkeypatch.setattr(security, "_token_cache", None)
    tok = security.get_api_token()
    assert len(tok) >= 32 and (tmp_path / "api_token").read_text() == tok
    if os.name == "posix":
        assert (os.stat(tmp_path / "api_token").st_mode & 0o077) == 0
    monkeypatch.setattr(security, "_token_cache", None)
    assert security.get_api_token() == tok          # stable across restarts


def test_session_ids_are_redacted_from_logs():
    rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s"', ("1.2.3.4", "GET", f"/api/data/{'ab' * 32}"), None)
    security.RedactSessionIds().filter(rec)
    assert "ab" * 32 not in rec.getMessage() and "<session>" in rec.getMessage()


def test_api_binds_to_localhost_by_default(monkeypatch):
    import importlib
    import config
    monkeypatch.delenv("API_HOST", raising=False)
    assert importlib.reload(config).API_HOST == "127.0.0.1"
