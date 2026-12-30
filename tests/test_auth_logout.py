"""Tests for BFF logout and the Keycloak end-session URL.

Real SessionStore, injected clock, ASGITransport. No Keycloak, PostgreSQL,
Docker or external network.
"""

import asyncio
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from fastapi import FastAPI

import app.auth as auth
from app.auth import build_logout_url, create_logout_router
from app.auth.login import SESSION_COOKIE
from app.auth.sessions import SessionError, SessionStore

BASE = "http://localhost:8000"
ISSUER = "http://localhost:8080/realms/ztx"
LAB_CLIENT = "ztx-lab-device"
EXPECTED_URL = (
    "http://localhost:8080/realms/ztx/protocol/openid-connect/logout"
    "?client_id=ztx-lab-device"
)
TOKEN = "synthetic-access-token"
OTHER_TOKEN = "synthetic-access-token-two"
SECRET = "synthetic-client-secret"
NOW = 1000.0
REQUEST_ID_SHAPE = re.compile(r"[0-9a-f]{32}")
TS_SHAPE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z"
)


class FakeClock:
    def __init__(self, now=NOW):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_env(*, secure_cookies=False):
    clock = FakeClock()
    store = SessionStore(clock=clock)
    app = FastAPI()
    app.include_router(create_logout_router(sessions=store, secure_cookies=secure_cookies))
    base = "https://localhost:8000" if secure_cookies else BASE
    return SimpleNamespace(app=app, store=store, clock=clock, base=base)


@pytest.fixture
def env():
    return make_env()


def new_session(env, token=TOKEN, remaining=300):
    return env.store.create(access_token=token, expires_at=env.clock() + remaining)


def drive(env, *, cookie=None, csrf=None, method="POST", path="/auth/logout",
          extra_headers=None, content=None):
    raw = []
    if cookie is not None:
        raw.append(("Cookie", f"{SESSION_COOKIE}={cookie}"))
    if csrf is not None:
        for value in (csrf if isinstance(csrf, list) else [csrf]):
            raw.append(("X-CSRF-Token", value))
    if extra_headers:
        raw.extend(extra_headers)

    async def scenario():
        transport = httpx.ASGITransport(app=env.app)
        async with httpx.AsyncClient(transport=transport, base_url=env.base) as client:
            return await client.request(method, path, headers=raw, content=content)

    response = asyncio.run(scenario())
    if response.status_code in (204, 400, 401):
        assert response.headers["cache-control"] == "no-store"
        assert REQUEST_ID_SHAPE.fullmatch(response.headers["x-request-id"])
        assert "location" not in response.headers
        if response.status_code != 204:
            assert response.headers["content-type"].startswith("text/html")
            assert "set-cookie" not in response.headers
    return response


def logout(env, session, csrf=None):
    return drive(env, cookie=session.session_id,
                 csrf=session.csrf_token if csrf is None else csrf)


def directive(response, name=SESSION_COOKIE):
    for value in response.headers.get_list("set-cookie"):
        if value.lower().startswith(name.lower() + "="):
            return value.lower()
    return None


def resolves(env, session_id):
    try:
        env.store.resolve(session_id)
        return True
    except SessionError:
        return False


def events(capsys):
    return [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]


# Successful logout
def test_successful_logout_returns_204_and_empty_body(env):
    session = new_session(env)
    response = logout(env, session)
    assert response.status_code == 204
    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"
    assert REQUEST_ID_SHAPE.fullmatch(response.headers["x-request-id"])


def test_successful_logout_removes_the_session(env):
    session = new_session(env)
    assert resolves(env, session.session_id)
    logout(env, session)
    assert not resolves(env, session.session_id)


@pytest.mark.parametrize("secure", [False, True])
def test_cookie_deletion_attributes(secure):
    env = make_env(secure_cookies=secure)
    response = logout(env, new_session(env))
    assert response.status_code == 204
    cookie = SimpleCookie(response.headers["set-cookie"])[SESSION_COOKIE]
    assert cookie.value == "" and cookie["max-age"] == "0"
    assert parsedate_to_datetime(cookie["expires"]) <= datetime.now(timezone.utc)
    assert cookie["path"] == "/" and not cookie["domain"]
    assert cookie["httponly"] and cookie["samesite"].lower() == "strict"
    assert bool(cookie["secure"]) is secure


def test_no_sensitive_content_in_success_response(env):
    session = new_session(env)
    response = logout(env, session)
    rendered = response.text + str(response.headers)
    for secret in (TOKEN, session.csrf_token, session.session_id, SECRET):
        assert secret not in rendered


def test_other_sessions_remain_valid(env):
    first = new_session(env)
    second = new_session(env, token=OTHER_TOKEN)
    logout(env, first)
    assert resolves(env, first.session_id) is False
    assert resolves(env, second.session_id) is True


def test_unrelated_cookies_are_untouched(env):
    session = new_session(env)
    response = drive(env, cookie=session.session_id, csrf=session.csrf_token,
                     extra_headers=[("Cookie", "theme=dark")])
    assert response.status_code == 204
    assert directive(response, "theme") is None
    assert len(response.headers.get_list("set-cookie")) == 1


# Csrf rejection
@pytest.mark.parametrize(
    "csrf,detail",
    [
        (None, "csrf_missing"),
        ("", "csrf_missing"),
        ("   ", "csrf_missing"),
        ("\t", "csrf_missing"),
        ("wrong-token", "csrf_mismatch"),
    ],
)
def test_csrf_rejections(env, capsys, csrf, detail):
    session = new_session(env)
    response = drive(env, cookie=session.session_id, csrf=csrf)
    assert response.status_code == 400
    assert "csrf validation failed" in response.text
    assert response.headers["cache-control"] == "no-store"
    assert directive(response) is None
    assert resolves(env, session.session_id)
    recorded = events(capsys)
    assert len(recorded) == 1
    assert recorded[0]["event"] == "logout_csrf_failed"
    assert recorded[0]["detail"] == detail


@pytest.mark.parametrize(
    "pattern",
    ["same", "conflict", "valid_first", "invalid_first"],
)
def test_duplicate_csrf_headers_are_rejected(env, capsys, pattern):
    session = new_session(env)
    good, bad = session.csrf_token, "wrong-token"
    pairs = {
        "same": [good, good],
        "conflict": [bad, "other-wrong"],
        "valid_first": [good, bad],
        "invalid_first": [bad, good],
    }
    response = drive(env, cookie=session.session_id, csrf=pairs[pattern])
    assert response.status_code == 400
    assert resolves(env, session.session_id)
    assert directive(response) is None
    assert events(capsys)[0]["detail"] == "csrf_invalid"


def test_cross_session_csrf_token_is_rejected(env):
    first = new_session(env)
    second = new_session(env, token=OTHER_TOKEN)
    response = drive(env, cookie=first.session_id, csrf=second.csrf_token)
    assert response.status_code == 400
    assert resolves(env, first.session_id) is True
    assert resolves(env, second.session_id) is True


@pytest.mark.parametrize("source", ["query", "body"])
def test_csrf_outside_the_header_is_ignored(env, source):
    session = new_session(env)
    field = f"csrf_token={session.csrf_token}"
    kwargs = {"path": "/auth/logout?" + field} if source == "query" else {"content": field.encode()}
    assert drive(env, cookie=session.session_id, **kwargs).status_code == 400
    assert resolves(env, session.session_id)


def test_original_csrf_remains_usable_after_rejection(env):
    session = new_session(env)
    drive(env, cookie=session.session_id, csrf="wrong-token")
    assert logout(env, session).status_code == 204


def test_csrf_rejection_does_not_leak_the_token(env, capsys):
    session = new_session(env)
    response = drive(env, cookie=session.session_id, csrf="S" * 43)
    rendered = response.text + capsys.readouterr().err
    assert "S" * 43 not in rendered
    assert session.csrf_token not in rendered


# Invalid session
@pytest.mark.parametrize(
    "cookie_mode",
    ["missing", "empty", "unknown", "expired", "logged_out"],
)
def test_invalid_session_returns_401(env, capsys, cookie_mode):
    session = new_session(env)
    cookie = {"missing": None, "empty": "", "unknown": "unknown-session"}.get(
        cookie_mode, session.session_id
    )
    if cookie_mode == "expired":
        env.clock.advance(300)
    elif cookie_mode == "logged_out":
        assert logout(env, session).status_code == 204

    response = drive(env, cookie=cookie, csrf=session.csrf_token)
    assert response.status_code == 401
    assert "missing token" in response.text
    assert response.headers["cache-control"] == "no-store"
    assert REQUEST_ID_SHAPE.fullmatch(response.headers["x-request-id"])
    assert events(capsys) == []


def test_repeated_logout_is_rejected(env):
    session = new_session(env)
    assert logout(env, session).status_code == 204
    assert logout(env, session).status_code == 401


def test_bearer_token_is_not_a_substitute(env):
    session = new_session(env)
    response = drive(env, csrf=session.csrf_token,
                     extra_headers=[("Authorization", f"Bearer {TOKEN}")])
    assert response.status_code == 401
    assert resolves(env, session.session_id)


def test_invalid_session_takes_precedence_over_missing_csrf(env, capsys):
    new_session(env)
    response = drive(env, cookie="unknown-session", csrf=None)
    assert response.status_code == 401
    assert events(capsys) == []


def test_invalid_session_with_duplicate_csrf_still_returns_401(env, capsys):
    session = new_session(env)
    response = drive(env, cookie="unknown-session",
                     csrf=[session.csrf_token, session.csrf_token])
    assert response.status_code == 401
    assert events(capsys) == []


def test_invalid_session_does_not_remove_a_live_session(env):
    live = new_session(env)
    drive(env, cookie="unknown-session", csrf=live.csrf_token)
    assert resolves(env, live.session_id) is True


# Expiry boundaries
@pytest.mark.parametrize("elapsed,expected", [(299.0, 204), (300.0, 401), (301.0, 401)])
def test_expiry_boundaries(env, elapsed, expected):
    session = new_session(env)
    env.clock.advance(elapsed)
    assert logout(env, session).status_code == expected


def test_no_jwt_leeway_extends_the_bff_session(env):
    session = new_session(env)
    env.clock.advance(310.0)
    assert logout(env, session).status_code == 401


def test_maximum_session_lifetime_is_300_seconds(env):
    assert new_session(env).max_age == 300
    with pytest.raises(SessionError):
        env.store.create(access_token=TOKEN, expires_at=env.clock() + 301)


def test_repeated_resolution_does_not_extend_expiry(env):
    session = new_session(env)
    env.clock.advance(200.0)
    env.store.resolve(session.session_id)
    env.clock.advance(100.0)
    assert logout(env, session).status_code == 401


# Authentication events
def test_event_fields_and_request_id_match(env, capsys):
    session = new_session(env)
    response = drive(env, cookie=session.session_id, csrf="wrong-token")
    record = events(capsys)[0]
    assert set(record) == {"ts", "request_id", "event", "reason", "detail"}
    assert TS_SHAPE.fullmatch(record["ts"])
    assert record["request_id"] == response.headers["x-request-id"]
    assert record["event"] == "logout_csrf_failed"
    assert record["reason"] == "csrf validation failed"
    assert "username" not in record


def test_successful_logout_emits_no_csrf_event(env, capsys):
    logout(env, new_session(env))
    assert events(capsys) == []


def test_logging_failure_preserves_the_rejection(env, monkeypatch):
    from app.auth import events as event_module

    broken = Mock()
    broken.write.side_effect = OSError("stderr unavailable")
    monkeypatch.setattr(event_module, "sys", SimpleNamespace(stderr=broken))
    session = new_session(env)
    assert logout(env, session, "wrong-token").status_code == 400
    broken.write.assert_called_once()
    assert resolves(env, session.session_id)


# Keycloak logout url
def test_exact_public_end_session_url():
    assert build_logout_url(issuer=ISSUER, client_id=LAB_CLIENT) == EXPECTED_URL


def test_trailing_slash_does_not_double_the_path():
    assert build_logout_url(issuer=ISSUER + "/", client_id=LAB_CLIENT) == EXPECTED_URL


def test_client_id_is_url_encoded():
    url = build_logout_url(issuer=ISSUER, client_id="a+b/c")
    assert url.endswith("?client_id=a%2Bb%2Fc")


def test_url_carries_no_tokens_or_hints():
    url = build_logout_url(issuer=ISSUER, client_id=LAB_CLIENT)
    for forbidden in ("id_token_hint", "access_token", "client_secret",
                      "refresh_token", "post_logout_redirect_uri", "state"):
        assert forbidden not in url


@pytest.mark.parametrize(
    "issuer",
    [
        None, "", "   ", 42, [], "http://localhost:8080",
        "http://keycloak:8080/realms/ztx/extra", "ftp://localhost:8080/realms/ztx",
        "http://user:pass@localhost:8080/realms/ztx",
        "http://localhost:8080/realms/ztx?x=1",
        "http://localhost:8080/realms/ztx#frag",
        "http://localhost:8080/realms/zt x",
        "http://localhost:8080\\realms/ztx",
        "http://[::1", ISSUER + "?", ISSUER + "#",
        "http://@host/realms/ztx", "http://host:/realms/ztx",
        "http://host:0/realms/ztx", "http://host:65536/realms/ztx",
        "http://host:abc/realms/ztx", "http://host/realms/.",
        "http://host/realms/..", "http://host/prefix/realms/ztx",
    ],
)
def test_malformed_issuer_is_rejected(issuer):
    with pytest.raises(ValueError):
        build_logout_url(issuer=issuer, client_id=LAB_CLIENT)


@pytest.mark.parametrize("client_id", [None, "", "   ", 42, []])
def test_missing_client_id_is_rejected(client_id):
    with pytest.raises(ValueError):
        build_logout_url(issuer=ISSUER, client_id=client_id)


def test_public_issuer_produces_no_internal_hostname():
    assert "keycloak:8080" not in build_logout_url(issuer=ISSUER, client_id=LAB_CLIENT)


def test_https_issuer_is_accepted():
    url = build_logout_url(issuer="https://idp.example/realms/ztx", client_id=LAB_CLIENT)
    assert url.startswith("https://idp.example/realms/ztx/protocol/openid-connect/logout?")


# Security and integration boundaries
@pytest.mark.parametrize("method", ["GET", "PUT", "PATCH", "DELETE", "OPTIONS"])
def test_other_methods_do_not_terminate_the_session(env, method):
    session = new_session(env)
    response = drive(env, cookie=session.session_id, csrf=session.csrf_token, method=method)
    assert response.status_code == 405
    assert resolves(env, session.session_id)


@pytest.mark.parametrize("duplicate", [False, True])
def test_one_atomic_logout_call(env, monkeypatch, duplicate):
    spy = Mock(wraps=env.store.logout)
    monkeypatch.setattr(env.store, "logout", spy)
    session = new_session(env)
    token = session.csrf_token
    response = logout(env, session, [token, "wrong"] if duplicate else token)
    assert response.status_code == (400 if duplicate else 204)
    spy.assert_called_once_with(
        session_id=session.session_id, csrf_token=None if duplicate else token
    )


def test_no_audit_opa_introspection_or_network_call(env, monkeypatch):
    import app.api.audit_gate as gate
    import app.pa as pa
    import app.security.introspection as introspection

    def forbidden(*args, **kwargs):
        raise AssertionError("logout must not reach this boundary")

    monkeypatch.setattr(gate, "write_audit", forbidden)
    monkeypatch.setattr(gate, "record_terminal_audit", forbidden)
    monkeypatch.setattr(pa, "request_access", forbidden)
    monkeypatch.setattr(introspection, "check_active", forbidden)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)

    session = new_session(env)
    assert logout(env, session, "wrong").status_code == 400
    assert logout(env, session).status_code == 204
    assert logout(env, session).status_code == 401


def test_logout_creates_no_new_session(env, monkeypatch):
    session = new_session(env)
    create = Mock(wraps=env.store.create)
    monkeypatch.setattr(env.store, "create", create)
    assert logout(env, session).status_code == 204
    create.assert_not_called()
    with pytest.raises(SessionError):
        env.store.resolve(session.session_id)
    assert logout(env, session).status_code == 401


def test_previous_exports_remain_available():
    previous = [
        "DeviceEntry", "DeviceRegistry", "DeviceRegistryError",
        "is_registered_device", "parse_device_registry",
        "PKCE_METHOD", "generate_code_challenge", "generate_code_verifier",
        "LOGIN_TRANSACTION_TTL_SECONDS", "LoginStart", "LoginTransaction",
        "LoginTransactionError", "LoginTransactionStore",
        "SESSION_MAX_AGE_SECONDS", "BrowserSession", "SessionStart",
        "SessionError", "CSRFError", "SessionStore", "requires_csrf", "validate_csrf",
        "OIDCError", "TokenPair", "exchange_authorization_code", "verify_id_token",
        "AUTH_EVENTS", "log_auth_event", "create_login_router",
    ]
    assert len(previous) == 28
    for name in previous + ["build_logout_url", "create_logout_router"]:
        assert name in auth.__all__
        assert hasattr(auth, name)


def test_import_reads_no_environment(monkeypatch):
    import importlib.util
    import app.auth.logout as module
    import os

    def forbidden(*args, **kwargs):
        raise AssertionError("environment access at import")

    monkeypatch.setattr(os, "getenv", forbidden)
    spec = importlib.util.spec_from_file_location("app.auth._logout_check", module.__file__)
    spec.loader.exec_module(importlib.util.module_from_spec(spec))


# Concurrency
def test_concurrent_logout_permits_exactly_one_success(env, monkeypatch):
    session, other = new_session(env), new_session(env, OTHER_TOKEN)
    barrier = threading.Barrier(2)
    original = env.store.logout

    def synchronized(**kwargs):
        barrier.wait(timeout=5)
        return original(**kwargs)

    monkeypatch.setattr(env.store, "logout", synchronized)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(logout, env, session) for _ in range(2)]
        statuses = sorted(f.result(timeout=10).status_code for f in futures)

    assert statuses == [204, 401]
    assert not resolves(env, session.session_id)
    assert env.store.resolve(other.session_id).access_token == OTHER_TOKEN


def test_browser_input_cannot_set_logout_destination(env):
    session = new_session(env)
    response = drive(
        env, cookie=session.session_id, csrf=session.csrf_token,
        path="/auth/logout?post_logout_redirect_uri=https://other.example",
        extra_headers=[("X-Forwarded-Host", "other.example")],
    )
    assert response.status_code == 204
    assert "other.example" not in str(response.headers)
