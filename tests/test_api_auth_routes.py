"""PEP-2 integration tests: authentication routes on the real application.

Real lifespan, real stores, real routers, real RSA verification. Only the
Keycloak HTTP endpoint, the JWKS fetch and the audit pool are simulated.
"""

import base64
import hashlib
import json
import re
import secrets
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient

from app.api import auth_routes, main
from app.auth import (
    LoginTransactionStore, SessionError, SessionStore, generate_code_challenge,
)

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


EXPECTED_ORIGIN = "http://localhost:8000"
ISSUER = "http://localhost:8080/realms/ztx"
PUBLIC_AUTH_URL = ISSUER + "/protocol/openid-connect/auth"
TOKEN_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token"
JWKS_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/certs"
CALLBACK_URI = EXPECTED_ORIGIN + "/auth/callback"
LOGOUT_URL = ISSUER + "/protocol/openid-connect/logout?client_id=ztx-lab-device"
LAB_CLIENT = "ztx-lab-device"
PEP_CLIENT = "ztx-pep"
LAB_SECRET = "synthetic-lab-secret"
DEVICE_ID = "lab-host-01"
REG_TOKEN = "synthetic-registration-token"
KID = "pep2-key"
LOGIN_COOKIE = "ztx_login"
SESSION_COOKIE = "ztx_session"

FORM = urlencode({"device_id": DEVICE_ID, "registration_token": REG_TOKEN}).encode()
FORM_HEADERS = [
    ("Origin", EXPECTED_ORIGIN),
    ("Content-Type", "application/x-www-form-urlencoded"),
]
CSRF_META = re.compile(r'<meta name="ztx-csrf-token" content="([^"]+)">')

VALID_ENV = {
    "KEYCLOAK_ISSUER": ISSUER,
    "KEYCLOAK_INTERNAL_URL": "http://keycloak:8080",
    "KEYCLOAK_REALM": "ztx",
    "PEP_CLIENT_ID": PEP_CLIENT,
    "PEP_CLIENT_SECRET": "synthetic-pep-secret",
    "LAB_DEVICE_CLIENT_ID": LAB_CLIENT,
    "LAB_DEVICE_CLIENT_SECRET": LAB_SECRET,
    "WEB_CLIENT_ID": "ztx-web",
    "WEB_REDIRECT_URI": "http://127.0.0.1:8090/callback",
    "LAB_DEVICE_REGISTRY": json.dumps([{
        "device_id": DEVICE_ID,
        "token_hash": hashlib.sha256(REG_TOKEN.encode()).hexdigest(),
        "status": "active",
        "registered_at": "2026-12-18T09:00:00Z",
    }]),
    "OPA_URL": "http://opa:8181",
    "OPA_DECISION_PATH": "/v1/data/ztx/authz/decision",
    "DATABASE_HOST": "postgres",
    "DATABASE_PORT": "5432",
    "DATABASE_NAME": "ztx",
    "PEP_DB_USER": "pep_writer",
    "PEP_DB_PASSWORD": "synthetic-db-password",
    "TZ": "Asia/Kolkata",
}


class Keycloak:
    """Bind each one-time code to the challenge and nonce actually issued."""

    def __init__(self, key):
        self.key = key
        self.now = int(time.time())
        self.codes = {}
        self.requests = []
        self.error = None
        self.access_overrides = {}
        self.id_overrides = {}
        self.issued = {}

    def arm(self, redirect):
        assert redirect.status_code == 303
        params = parse_qs(urlsplit(redirect.headers["location"]).query)
        code = "code-" + secrets.token_urlsafe(9)
        self.codes[code] = (params["code_challenge"][0], params["nonce"][0])
        return params["state"][0], code

    def tokens(self, nonce):
        now = self.now
        common = {"iss": ISSUER, "sub": "alice-id", "iat": now, "exp": now + 300}
        access = {
            **common, "aud": PEP_CLIENT, "preferred_username": "alice",
            "realm_access": {"roles": ["service_a_user"]}, "device_trusted": True,
            **self.access_overrides,
        }
        identity = {
            **common, "aud": LAB_CLIENT, "azp": LAB_CLIENT, "nonce": nonce,
            **self.id_overrides,
        }
        self.issued = {
            name: jwt.encode(payload, self.key, algorithm="RS256", headers={"kid": KID})
            for name, payload in (("access_token", access), ("id_token", identity))
        }
        return self.issued

    async def handle(self, request):
        await request.aread()
        self.requests.append(request)
        assert str(request.url) == TOKEN_URL
        if self.error is not None:
            raise self.error
        scheme, _, encoded = request.headers["authorization"].partition(" ")
        assert scheme == "Basic"
        assert base64.b64decode(encoded).decode() == f"{LAB_CLIENT}:{LAB_SECRET}"
        form = parse_qs(request.content.decode())
        assert form["grant_type"] == ["authorization_code"]
        assert form["redirect_uri"] == [CALLBACK_URI]
        binding = self.codes.pop(form["code"][0], None)
        if binding is None:
            return httpx.Response(400, json={"error": "invalid_grant"})
        if generate_code_challenge(form["code_verifier"][0]) != binding[0]:
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(200, json={
            **self.tokens(binding[1]), "expires_in": 300, "token_type": "Bearer",
        })


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def app_env(monkeypatch, signing_key):
    for name, value in VALID_ENV.items():
        monkeypatch.setenv(name, value)

    pool = Mock()
    monkeypatch.setattr(main, "open_pool", pool.open)
    monkeypatch.setattr(main, "close_pool", pool.close)

    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
    entry.update({"kid": KID, "alg": "RS256", "use": "sig"})

    def fake_fetch(self):
        assert str(self.uri) == JWKS_URL
        self._last_successful_fetch = time.monotonic()
        return {"keys": [entry]}

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)

    keycloak = Keycloak(signing_key)
    # Freeze the stores at the mock issuer's timestamp for exact expiry assertions.
    def clock():
        return keycloak.now

    monkeypatch.setattr(main, "SessionStore", lambda: SessionStore(clock=clock))
    monkeypatch.setattr(main, "LoginTransactionStore", lambda: LoginTransactionStore(clock=clock))

    async def handle(self, request):
        return await keycloak.handle(request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    return SimpleNamespace(app=main.create_app(), keycloak=keycloak, pool=pool)


def browser(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=EXPECTED_ORIGIN)


@asynccontextmanager
async def running(app):
    async with app.router.lifespan_context(app), browser(app) as client:
        yield client


@pytest.fixture
async def alice(app_env):
    async with running(app_env.app) as client:
        yield client


async def login(browser, keycloak, *, content=FORM, headers=FORM_HEADERS):
    start = await browser.post("/auth/login", content=content, headers=headers)
    if start.status_code != 303:
        return start, None, None
    state, code = keycloak.arm(start)
    return start, state, code


async def sign_in(browser, keycloak):
    _, state, code = await login(browser, keycloak)
    response = await browser.get("/auth/callback", params={"code": code, "state": state})
    assert response.status_code == 200
    return browser.cookies[SESSION_COOKIE]


def cookie_line(response, name):
    for value in response.headers.get_list("set-cookie"):
        if value.lower().startswith(name.lower() + "="):
            return value.lower()
    return None


def events(capsys):
    return [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]


def surface(app):
    return [
        (route.path, tuple(sorted(route.methods)) if route.methods is not None else None)
        for route in app.routes
    ]


PROTECTED = [("/{service}", None), ("/{service}/{path:path}", None)]
CONSTRUCTION_SURFACE = [("/healthz", ("GET",)), *PROTECTED]
RUNNING_SURFACE = [
    ("/healthz", ("GET",)),
    ("/auth/login", ("POST",)),
    ("/auth/callback", ("GET",)),
    ("/auth/logout", ("POST",)),
    *PROTECTED,
]


def test_construction_registers_only_liveness():
    assert surface(main.create_app()) == CONSTRUCTION_SURFACE


async def test_running_surface_and_repeated_cycles(app_env):
    app = app_env.app
    lifespan = app.router.lifespan_context
    for _ in range(2):
        async with running(app):
            assert surface(app) == RUNNING_SURFACE
        assert surface(app) == CONSTRUCTION_SURFACE
        assert app.router.lifespan_context is lifespan
    assert app_env.pool.close.call_count == 2


async def test_second_cycle_uses_fresh_resources(app_env):
    app = app_env.app
    async with running(app) as alice:
        first = app.state.runtime
        old_id = await sign_in(alice, app_env.keycloak)
    async with running(app) as alice:
        runtime = app.state.runtime
        assert runtime is not first
        assert runtime.identity_http is not first.identity_http
        with pytest.raises(SessionError):
            runtime.sessions.resolve(old_id)
        await sign_in(alice, app_env.keycloak)


async def test_applications_do_not_share_sessions(app_env):
    first, second = app_env.app, main.create_app()
    async with running(first) as alice:
        sessions = first.state.runtime.sessions
        old_id = await sign_in(alice, app_env.keycloak)
    async with running(second) as bob:
        await sign_in(bob, app_env.keycloak)
        assert sessions is not second.state.runtime.sessions
        with pytest.raises(SessionError):
            second.state.runtime.sessions.resolve(old_id)


async def test_factories_receive_the_lifespan_runtime(app_env, monkeypatch):
    login_spy = Mock(wraps=auth_routes.create_login_router)
    logout_spy = Mock(wraps=auth_routes.create_logout_router)
    monkeypatch.setattr(auth_routes, "create_login_router", login_spy)
    monkeypatch.setattr(auth_routes, "create_logout_router", logout_spy)

    app = app_env.app
    async with running(app):
        runtime = app.state.runtime
        assert login_spy.call_count == logout_spy.call_count == 1
        login_args = login_spy.call_args.kwargs
        assert login_args["http"] is runtime.identity_http
        assert login_args["jwks_client"] is runtime.jwks_client
        assert login_args["device_registry"] is runtime.device_registry
        assert login_args["transactions"] is runtime.login_transactions
        assert login_args["sessions"] is runtime.sessions
        assert logout_spy.call_args.kwargs["sessions"] is runtime.sessions
        assert login_args["expected_origin"] == EXPECTED_ORIGIN
        assert login_args["callback_uri"] == CALLBACK_URI
        assert login_args["authorization_url"] == PUBLIC_AUTH_URL
        assert login_args["token_url"] == TOKEN_URL
        assert login_args["issuer"] == ISSUER
        assert login_args["secure_cookies"] is False
        assert logout_spy.call_args.kwargs["secure_cookies"] is False
        assert app.state.keycloak_logout_url == LOGOUT_URL

    assert app_env.app.state.keycloak_logout_url is None


async def test_clients_open_during_lifespan_and_closed_after(app_env):
    app = app_env.app
    async with running(app):
        runtime = app.state.runtime
        clients = (runtime.identity_http, runtime.policy_http, runtime.upstream_http)
        assert all(not c.is_closed for c in clients)
    assert all(c.is_closed for c in clients)
    assert app_env.pool.close.call_count == 1


async def test_login_redirects_to_public_keycloak(app_env, alice):
    start, state, code = await login(alice, app_env.keycloak)
    location = start.headers["location"]
    assert location.partition("?")[0] == PUBLIC_AUTH_URL
    assert "keycloak:8080" not in location
    params = parse_qs(urlsplit(location).query)
    assert params["client_id"] == [LAB_CLIENT]
    assert params["redirect_uri"] == [CALLBACK_URI]
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid profile"]
    assert params["code_challenge_method"] == ["S256"]
    assert params["state"] == [state]
    assert len(params["nonce"][0]) == 43
    assert len(params["code_challenge"][0]) == 43
    for secret in (LAB_SECRET, REG_TOKEN, code):
        assert secret not in location
    assert "code_verifier" not in location and "client_secret" not in location

    directive = cookie_line(start, LOGIN_COOKIE)
    assert "httponly" in directive and "samesite=lax" in directive
    assert "path=/auth" in directive and "max-age=120" in directive
    assert "secure" not in directive and "domain" not in directive
    assert start.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "kwargs,detail",
    [
        ({"headers": [("Content-Type", "application/x-www-form-urlencoded")]}, "origin_mismatch"),
        ({"headers": [("Origin", "http://evil.example"),
                      ("Content-Type", "application/x-www-form-urlencoded")]}, "origin_mismatch"),
        ({"content": urlencode({"device_id": DEVICE_ID, "registration_token": "wrong"}).encode()},
         "device_not_registered"),
        ({"content": urlencode({"device_id": "unknown", "registration_token": REG_TOKEN}).encode()},
         "device_not_registered"),
        ({"content": b"device_id=lab-host-01"}, "invalid_registration_fields"),
    ],
)
async def test_login_rejections(app_env, capsys, kwargs, detail, alice):
    response, _, _ = await login(alice, app_env.keycloak, **kwargs)
    assert response.status_code == (400 if detail == "origin_mismatch" else 403)
    assert alice.cookies.get(LOGIN_COOKIE) is None
    assert app_env.keycloak.requests == []
    record, = events(capsys)
    assert record["detail"] == detail
    assert record["request_id"] == response.headers["x-request-id"]


async def test_issuer_trailing_slash_does_not_double_the_path(app_env, monkeypatch):
    monkeypatch.setenv("KEYCLOAK_ISSUER", ISSUER + "/")
    app = main.create_app()

    async with running(app) as alice:
        start, _, _ = await login(alice, app_env.keycloak)
        assert start.headers["location"].partition("?")[0] == PUBLIC_AUTH_URL
        assert app.state.runtime.settings.keycloak_issuer == ISSUER + "/"


async def test_complete_login_callback_logout_lifecycle(app_env, capsys, alice):
    runtime = app_env.app.state.runtime
    start, state, code = await login(alice, app_env.keycloak)
    callback = await alice.get(f"/auth/callback?code={code}&state={state}")
    assert callback.status_code == 200
    assert len(app_env.keycloak.requests) == 1
    assert not app_env.keycloak.codes

    assert "max-age=0" in cookie_line(callback, LOGIN_COOKIE)
    assert alice.cookies.get(LOGIN_COOKIE) is None
    session_id = alice.cookies.get(SESSION_COOKIE)
    assert session_id
    session = runtime.sessions.resolve(session_id)
    assert session.access_token == app_env.keycloak.issued["access_token"]

    csrf = CSRF_META.search(callback.text).group(1)
    assert csrf == session.csrf_token
    directive = cookie_line(callback, SESSION_COOKIE)
    assert "httponly" in directive and "samesite=strict" in directive
    assert "path=/" in directive and "max-age=300" in directive
    assert callback.headers["cache-control"] == "no-store"

    out = await alice.post("/auth/logout", headers=[("X-CSRF-Token", csrf)])
    assert out.status_code == 204 and out.content == b""
    assert alice.cookies.get(SESSION_COOKIE) is None
    with pytest.raises(SessionError):
        runtime.sessions.resolve(session_id)
    again = await alice.post("/auth/logout", headers=[("X-CSRF-Token", csrf)])
    assert again.status_code == 401

    output = out.text + str(out.headers)
    for secret in (*app_env.keycloak.issued.values(), LAB_SECRET, REG_TOKEN, code, session_id):
        assert secret not in callback.text + output
    assert csrf not in output
    assert events(capsys) == []


@pytest.mark.parametrize(
    "mode,detail",
    [
        ("no_cookie", "correlation_missing"),
        ("unknown_cookie", "correlation_invalid"),
        ("expired", "transaction_expired"),
        ("bad_access", "access_token_invalid"),
        ("wrong_state", "state_mismatch"),
        ("no_state", "state_missing"),
        ("duplicate_state", "state_missing"),
        ("no_code", "callback_parameters_invalid"),
        ("provider_error", "callback_parameters_invalid"),
        ("bad_nonce", "invalid_nonce"),
        ("bad_audience", "invalid_audience"),
        ("untrusted_device", "device_not_trusted"),
    ],
)
async def test_callback_failures(app_env, capsys, mode, detail, alice):
    _, state, code = await login(alice, app_env.keycloak)
    query = f"code={code}&state={state}"
    headers = {}
    if mode == "no_cookie":
        headers = {"Cookie": ""}
    elif mode == "unknown_cookie":
        headers = {"Cookie": f"{LOGIN_COOKIE}=unknown"}
    elif mode == "expired":
        app_env.keycloak.now += 120
    elif mode == "bad_access":
        app_env.keycloak.access_overrides = {"aud": "wrong-client"}
    elif mode == "wrong_state":
        query = f"code={code}&state=wrong"
    elif mode == "no_state":
        query = f"code={code}"
    elif mode == "duplicate_state":
        query = f"code={code}&state={state}&state={state}"
    elif mode == "no_code":
        query = f"state={state}"
    elif mode == "provider_error":
        query = f"code={code}&state={state}&error=access_denied"
    elif mode == "bad_nonce":
        app_env.keycloak.id_overrides = {"nonce": "wrong-nonce"}
    elif mode == "bad_audience":
        app_env.keycloak.id_overrides = {"aud": PEP_CLIENT}
    else:
        app_env.keycloak.access_overrides = {"device_trusted": False}

    response = await alice.get(f"/auth/callback?{query}", headers=headers)
    assert response.status_code == 400
    assert alice.cookies.get(SESSION_COOKIE) is None
    assert "max-age=0" in cookie_line(response, LOGIN_COOKIE)
    record, = events(capsys)
    assert record["event"] == "callback_rejected"
    assert record["detail"] == detail
    for secret in (code, state, REG_TOKEN, LAB_SECRET, *app_env.keycloak.issued.values()):
        assert secret not in response.text + json.dumps(record)

    replay = await alice.get(f"/auth/callback?code={code}&state={state}")
    assert replay.status_code == 400


async def test_token_endpoint_unavailable_is_503(app_env, capsys, alice):
    start, state, code = await login(alice, app_env.keycloak)
    app_env.keycloak.error = httpx.ConnectError("refused")
    response = await alice.get(f"/auth/callback?code={code}&state={state}")
    assert response.status_code == 503
    assert "identity service unavailable" in response.text
    assert alice.cookies.get(SESSION_COOKIE) is None
    assert events(capsys)[0]["reason"] == "identity service unavailable"


async def test_replayed_callback_creates_no_second_session(app_env, alice):
    start, state, code = await login(alice, app_env.keycloak)
    first = await alice.get(f"/auth/callback?code={code}&state={state}")
    assert first.status_code == 200
    cookie = alice.cookies[SESSION_COOKIE]
    assert first.headers.get_list("set-cookie")
    replay = await alice.get(
        f"/auth/callback?code={code}&state={state}",
        headers={"Cookie": f"{LOGIN_COOKIE}={start.cookies[LOGIN_COOKIE]}"},
    )
    assert replay.status_code == 400
    assert len(app_env.keycloak.requests) == 1
    assert cookie and alice.cookies[SESSION_COOKIE] == cookie
    assert cookie_line(replay, SESSION_COOKIE) is None


async def test_browser_without_cookie_cannot_use_anothers_state(app_env):
    app = app_env.app
    async with running(app) as alice, browser(app) as mallory:
        start, state, code = await login(alice, app_env.keycloak)
        assert (await mallory.get(f"/auth/callback?code={code}&state={state}")).status_code == 400
        assert mallory.cookies.get(SESSION_COOKIE) is None
        assert (await alice.get(f"/auth/callback?code={code}&state={state}")).status_code == 200


@pytest.mark.parametrize("supplied", [None, "wrong-token", "duplicate"])
async def test_failed_logout_preserves_the_session(app_env, capsys, supplied, alice):
    session_id = await sign_in(alice, app_env.keycloak)
    csrf = app_env.app.state.runtime.sessions.resolve(session_id).csrf_token
    capsys.readouterr()

    headers = []
    if supplied == "wrong-token":
        headers = [("X-CSRF-Token", "wrong-token")]
    elif supplied == "duplicate":
        headers = [("X-CSRF-Token", csrf), ("X-CSRF-Token", csrf)]
    response = await alice.post("/auth/logout", headers=headers)
    assert response.status_code == 400
    assert cookie_line(response, SESSION_COOKIE) is None
    assert app_env.app.state.runtime.sessions.resolve(session_id).csrf_token == csrf
    assert events(capsys)[0]["event"] == "logout_csrf_failed"
    assert (await alice.post(
        "/auth/logout", headers=[("X-CSRF-Token", csrf)]
    )).status_code == 204


async def test_logout_url_is_public_and_secret_free(app_env, alice):
    session_id = await sign_in(alice, app_env.keycloak)
    session = app_env.app.state.runtime.sessions.resolve(session_id)
    url = app_env.app.state.keycloak_logout_url
    assert url == LOGOUT_URL
    parts = urlsplit(url)
    assert parts.netloc == "localhost:8080"
    assert parts.path == "/realms/ztx/protocol/openid-connect/logout"
    assert parse_qs(parts.query) == {"client_id": [LAB_CLIENT]}
    for secret in (session.access_token, LAB_SECRET, REG_TOKEN, session_id):
        assert secret not in url
    assert "id_token_hint" not in url
    assert (await alice.post(
        "/auth/logout",
        headers={"X-CSRF-Token": session.csrf_token},
    )).status_code == 204
    assert len(app_env.keycloak.requests) == 1


async def test_auth_routes_reach_no_audit_opa_or_forwarding(app_env, monkeypatch):
    import app.api.audit_gate as gate
    import app.api.forwarding as forwarding
    import app.audit.writer as writer
    import app.pa as pa
    import app.policy as policy

    forbidden = Mock(side_effect=AssertionError("unexpected protected request"))

    for module, name in [
        (gate, "write_audit"), (gate, "record_terminal_audit"),
        (writer, "write_audit"), (pa, "request_access"),
        (policy, "query_opa"), (forwarding, "forward_request"),
    ]:
        monkeypatch.setattr(module, name, forbidden)

    app = app_env.app
    async with running(app) as alice:
        session_id = await sign_in(alice, app_env.keycloak)
        csrf = app.state.runtime.sessions.resolve(session_id).csrf_token
        assert (await alice.post(
            "/auth/logout", headers=[("X-CSRF-Token", csrf)]
        )).status_code == 204

    forbidden.assert_not_called()


def test_renderer_escapes_and_exposes_only_the_csrf_token():
    page = auth_routes.render_login_page('a"b<c>&d')
    assert page.strip().startswith("<!doctype html>")
    assert 'content="a&quot;b&lt;c&gt;&amp;d"' in page
    assert "<meta name=\"ztx-csrf-token\"" in page
    for forbidden in ("access_token", "id_token", "session_id", "registration"):
        assert forbidden not in page


async def test_healthz_remains_available_with_auth_mounted(app_env, alice):
    response = await alice.get("/healthz")
    assert response.status_code == 200
    assert "set-cookie" not in response.headers


async def test_route_setup_failure_cleans_runtime(app_env, monkeypatch):
    app = app_env.app
    original = surface(app)
    clients = []

    def fail(**kwargs):
        clients.append(kwargs["http"])
        raise ValueError("router failed")

    monkeypatch.setattr(auth_routes, "create_login_router", fail)
    with pytest.raises(ValueError, match="router failed"):
        async with running(app):
            pytest.fail("startup should fail")
    assert clients[0].is_closed and app_env.pool.close.call_count == 1
    assert app.state.runtime is app.state.keycloak_logout_url is None
    assert surface(app) == original


async def test_fixed_routes_precede_catch_all(app_env):
    app = app_env.app

    @app.api_route("/{service}/{path:path}", methods=["GET", "POST"])
    async def fallback():
        pytest.fail("auth request reached the protected route")

    original = surface(app)
    async with running(app) as alice:
        session_id = await sign_in(alice, app_env.keycloak)
        csrf = app.state.runtime.sessions.resolve(session_id).csrf_token
        assert (await alice.post("/auth/logout", headers={"X-CSRF-Token": csrf})).status_code == 204
    assert surface(app) == original


async def test_unknown_session_is_rejected(app_env):
    async with running(app_env.app) as alice:
        response = await alice.post("/auth/logout", headers={"Cookie": "ztx_session=unknown"})
        assert response.status_code == 401
        assert not app_env.keycloak.requests
