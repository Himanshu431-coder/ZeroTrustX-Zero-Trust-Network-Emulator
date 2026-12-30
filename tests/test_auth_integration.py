"""AUTH-8 integration tests: complete authentication lifecycles across AUTH-1..7.

Real stores, real routers, real RSA signature verification. Only the Keycloak
HTTP endpoints, the JWKS fetch and the UI renderer are simulated.
"""

import asyncio
import base64
import hashlib
import json
import re
import secrets
import time
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError

from app.api.context import build_trusted_input
from app.auth import oidc, login as login_module, logout as logout_module
from app.security import tokens as security_tokens
from app.auth import (
    SESSION_MAX_AGE_SECONDS,
    LoginTransactionStore,
    SessionError,
    SessionStore,
    build_logout_url,
    create_login_router,
    create_logout_router,
    generate_code_challenge,
    generate_code_verifier,
    parse_device_registry,
    validate_csrf,
)
from app.mapping import map_request
from app.security.errors import IdentityUnavailable, SessionNotActive
from app.security.introspection import check_active
from app.security.tokens import (
    build_jwks_client,
    extract_device_trusted,
    extract_roles,
    verify_access_token,
)

BASE_URL = "http://localhost:8000"
EXPECTED_ORIGIN = "http://localhost:8000"
ISSUER = "http://localhost:8080/realms/ztx"
AUTHORIZATION_URL = "http://localhost:8080/realms/ztx/protocol/openid-connect/auth"
TOKEN_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token"
JWKS_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/certs"
INTROSPECTION_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token/introspect"
CALLBACK_URI = "http://localhost:8000/auth/callback"
LOGOUT_URL = (
    "http://localhost:8080/realms/ztx/protocol/openid-connect/logout"
    "?client_id=ztx-lab-device"
)
LAB_CLIENT = "ztx-lab-device"
PEP_CLIENT = "ztx-pep"
LAB_SECRET = "synthetic-lab-client-secret"
PEP_SECRET = "synthetic-pep-secret"
DEVICE_ID = "lab-host-01"
REG_TOKEN = "synthetic-registration-token"
NOW = 1_800_000_000
KID = "integration-key-1"
LOGIN_COOKIE = "ztx_login"
SESSION_COOKIE = "ztx_session"
DROP = object()

REQUEST_ID_SHAPE = re.compile(r"[0-9a-f]{32}")
TS_SHAPE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z"
)
CSRF_SHAPE = re.compile(r'<span id="csrf">([^<]+)</span>')


class FakeClock:
    """Advance server time independently of the browser cookie jar."""

    def __init__(self, now=NOW):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def signing_key():
    return make_key()


@pytest.fixture(scope="module")
def rogue_key():
    return make_key()


def jwk_entry(private_key):
    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    entry.update({"kid": KID, "alg": "RS256", "use": "sig"})
    return entry


class KeycloakSimulator:
    """Bind each one-time code to its original challenge and nonce."""

    def __init__(self, key, clock):
        self.clock = clock
        self.codes = {}
        self.token_requests, self.introspection_requests = [], []
        self.transport_error = self.response_override = self.introspection_error = None
        self.access_overrides, self.id_overrides = {}, {}
        self.keys = {"access_token": key, "id_token": key}
        self.expires_in, self.active = 300, True
        self.issued = {}

    def arm(self, redirect):
        assert redirect.status_code == 303
        location = redirect.headers["location"]
        assert location.partition("?")[0] == AUTHORIZATION_URL
        params = parse_qs(urlsplit(location).query)
        code = "code-" + secrets.token_urlsafe(9)
        self.codes[code] = (params["code_challenge"][0], params["nonce"][0])
        return params["state"][0], code

    def issue(self, nonce):
        now = int(self.clock())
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
        for name, claims in (("access_token", access), ("id_token", identity)):
            payload = {k: v for k, v in claims.items() if v is not DROP}
            self.issued[name] = jwt.encode(
                payload, self.keys[name], algorithm="RS256", headers={"kid": KID}
            )
        return httpx.Response(200, json={
            **self.issued, "expires_in": self.expires_in, "token_type": "Bearer",
        })

    def handle(self, request):
        assert request.method == "POST"
        form = parse_qs(request.content.decode(), keep_blank_values=True)
        scheme, _, encoded = request.headers["authorization"].partition(" ")
        assert scheme == "Basic"
        credentials = base64.b64decode(encoded).decode()
        if str(request.url) == INTROSPECTION_URL:
            self.introspection_requests.append(request)
            assert credentials == f"{PEP_CLIENT}:{PEP_SECRET}"
            assert form == {"token": [self.issued["access_token"]]}
            if self.introspection_error:
                raise self.introspection_error
            return httpx.Response(200, json={"active": self.active})

        assert str(request.url) == TOKEN_URL
        self.token_requests.append(request)
        if self.transport_error:
            raise self.transport_error
        assert credentials == f"{LAB_CLIENT}:{LAB_SECRET}"
        assert form["grant_type"] == ["authorization_code"]
        assert form["redirect_uri"] == [CALLBACK_URI]
        code, = form["code"]
        verifier, = form["code_verifier"]
        binding = self.codes.pop(code, None)
        if not binding or generate_code_challenge(verifier) != binding[0]:
            return httpx.Response(400, json={"error": "invalid_grant"})
        if self.response_override is not None:
            return self.response_override
        return self.issue(binding[1])


class Browser:
    """One cookie jar, preserved across independently driven requests."""

    def __init__(self, env):
        self.app = env.app
        self.base = env.base
        self.cookies = httpx.Cookies()

    def request(self, method, path, **kwargs):
        async def scenario():
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(
                transport=transport, base_url=self.base, cookies=self.cookies
            ) as client:
                response = await client.request(method, path, follow_redirects=False, **kwargs)
                self.cookies = client.cookies
                return response

        return asyncio.run(scenario())


def make_env(monkeypatch, key, *, secure_cookies=False, registry_status="active"):
    clock = FakeClock()
    for module in (oidc, security_tokens):
        monkeypatch.setattr(module, "time", SimpleNamespace(time=clock, monotonic=time.monotonic))

    jwks = build_jwks_client(
        JWKS_URL, timeout_seconds=2, lifespan_seconds=300, cooldown_seconds=30
    )
    state = {"unavailable": False}

    def fake_fetch(self):
        if state["unavailable"]:
            raise PyJWKClientConnectionError("jwks unreachable")
        self._last_successful_fetch = time.monotonic()
        return {"keys": [jwk_entry(key)]}

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)

    digest = hashlib.sha256(REG_TOKEN.encode("utf-8")).hexdigest()
    registry = parse_device_registry(json.dumps([{
        "device_id": DEVICE_ID, "token_hash": digest,
        "status": registry_status, "registered_at": "2026-12-18T09:00:00Z",
    }]))

    base = "https://localhost:8000" if secure_cookies else BASE_URL
    transactions = LoginTransactionStore(clock=clock)
    sessions = SessionStore(clock=clock)
    keycloak = KeycloakSimulator(key, clock)
    keycloak_client = httpx.AsyncClient(transport=httpx.MockTransport(keycloak.handle))

    rendered = []
    create = Mock(wraps=sessions.create)
    monkeypatch.setattr(sessions, "create", create)

    def render_ui(csrf_token):
        rendered.append(csrf_token)
        return f'<!doctype html><p>signed in</p><span id="csrf">{csrf_token}</span>'

    app = FastAPI()
    app.include_router(create_login_router(
        http=keycloak_client, jwks_client=jwks, device_registry=registry,
        transactions=transactions, sessions=sessions,
        expected_origin=base, authorization_url=AUTHORIZATION_URL,
        token_url=TOKEN_URL, issuer=ISSUER, callback_uri=base + "/auth/callback",
        lab_device_client_id=LAB_CLIENT, lab_device_client_secret=LAB_SECRET,
        pep_client_id=PEP_CLIENT, secure_cookies=secure_cookies, render_ui=render_ui,
    ))
    app.include_router(create_logout_router(sessions=sessions, secure_cookies=secure_cookies))

    return SimpleNamespace(
        app=app, clock=clock, sessions=sessions, transactions=transactions,
        keycloak=keycloak, keycloak_client=keycloak_client, jwks=jwks,
        jwks_state=state, rendered=rendered, create=create,
        base=base,
    )


@pytest.fixture
def env(monkeypatch, signing_key):
    environment = make_env(monkeypatch, signing_key)
    yield environment
    asyncio.run(environment.keycloak_client.aclose())


def browser(env):
    return Browser(env)


@pytest.fixture
def alice(env):
    return browser(env)


def start_login(browser, *, device_id=DEVICE_ID, registration_token=REG_TOKEN,
                origin=EXPECTED_ORIGIN, content=None,
                content_type="application/x-www-form-urlencoded", extra_headers=None):
    headers = []
    if origin is not None:
        headers.append(("Origin", origin))
    if content_type is not None:
        headers.append(("Content-Type", content_type))
    if extra_headers:
        headers.extend(extra_headers)
    if content is None:
        content = urlencode(
            {"device_id": device_id, "registration_token": registration_token}
        ).encode()
    return browser.request("POST", "/auth/login", content=content, headers=headers)


def do_callback(browser, query, cookie=None):
    headers = {} if cookie is None else {"Cookie": f"{LOGIN_COOKIE}={cookie}"}
    response = browser.request("GET", "/auth/callback?" + query, headers=headers)
    assert "max-age=0" in cookie_directive(response, LOGIN_COOKIE)
    assert browser.cookies.get(LOGIN_COOKIE) is None
    if response.status_code != 200:
        assert cookie_directive(response, SESSION_COOKIE) is None
    return response


def begin(env, client):
    return env.keycloak.arm(start_login(client))


def complete_login(env, browser):
    state, code = begin(env, browser)
    response = do_callback(browser, f"code={code}&state={state}")
    assert response.status_code == 200
    return response


def logout(browser, csrf=None):
    values = csrf if isinstance(csrf, list) else ([] if csrf is None else [csrf])
    headers = [("X-CSRF-Token", value) for value in values]
    return browser.request("POST", "/auth/logout", headers=headers)


def cookie_directive(response, name):
    for value in response.headers.get_list("set-cookie"):
        if value.lower().startswith(name.lower() + "="):
            return value.lower()
    return None


def resolves(env, session_id):
    try:
        env.sessions.resolve(session_id)
        return True
    except SessionError:
        return False


def events(capsys):
    return [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]


def csrf_from(html):
    return CSRF_SHAPE.search(html).group(1)


# A. complete successful BFF lifecycle
def test_complete_bff_lifecycle(env, alice, capsys):

    start = start_login(alice)
    assert start.status_code == 303
    assert start.headers["location"].startswith(AUTHORIZATION_URL)
    login_cookie = alice.cookies.get(LOGIN_COOKIE)
    assert login_cookie

    params = parse_qs(urlsplit(start.headers["location"]).query)
    assert params["client_id"] == [LAB_CLIENT]
    assert params["redirect_uri"] == [CALLBACK_URI]
    assert params["code_challenge_method"] == ["S256"]
    state, code = env.keycloak.arm(start)
    assert params["state"] == [state]
    assert params["nonce"] == [env.keycloak.codes[code][1]]

    callback = do_callback(alice, f"code={code}&state={state}")
    assert callback.status_code == 200
    assert len(env.keycloak.token_requests) == 1
    assert not env.keycloak.codes

    session_id = alice.cookies.get(SESSION_COOKIE)
    assert session_id
    session = env.sessions.resolve(session_id)
    verified = verify_access_token(
        session.access_token, jwks_client=env.jwks, issuer=ISSUER,
        audience=PEP_CLIENT, leeway_seconds=30,
    )
    assert verified["preferred_username"] == "alice"
    assert session.expires_at == verified["exp"]

    csrf = csrf_from(callback.text)
    assert csrf == env.rendered[0]
    assert validate_csrf(session, csrf) is None

    out = logout(alice, csrf)
    assert out.status_code == 204
    assert out.content == b""
    assert alice.cookies.get(SESSION_COOKIE) is None
    assert resolves(env, session_id) is False
    assert logout(alice, csrf).status_code == 401
    assert not env.keycloak.introspection_requests

    assert session.access_token == env.keycloak.issued["access_token"]
    for secret in (*env.keycloak.issued.values(), LAB_SECRET, REG_TOKEN, code, session_id):
        assert secret not in callback.text + out.text + str(out.headers)
    assert csrf not in out.text + str(out.headers)
    assert events(capsys) == []


# B. registration and origin
def test_login_cookie_attributes(env):
    response = start_login(browser(env))
    directive = cookie_directive(response, LOGIN_COOKIE)
    assert "httponly" in directive and "samesite=lax" in directive
    assert "path=/auth" in directive and "max-age=120" in directive
    assert "domain" not in directive and "secure" not in directive


def test_secure_login_cookie(monkeypatch, signing_key):
    secure = make_env(monkeypatch, signing_key, secure_cookies=True)
    try:
        start = start_login(browser(secure), origin=secure.base)
        assert start.status_code == 303
        assert "secure" in cookie_directive(start, LOGIN_COOKIE)
    finally:
        asyncio.run(secure.keycloak_client.aclose())


@pytest.mark.parametrize("origin", [None, "http://evil.example", "null", EXPECTED_ORIGIN + "/"])
def test_origin_failures(env, alice, capsys, origin):
    response = start_login(alice, origin=origin)
    assert response.status_code == 400
    assert "csrf validation failed" in response.text
    assert alice.cookies.get(LOGIN_COOKIE) is None
    assert env.keycloak.token_requests == []
    recorded = events(capsys)
    assert len(recorded) == 1 and recorded[0]["event"] == "login_csrf_failed"


def test_duplicate_origin_is_rejected(env, capsys):
    response = start_login(
        browser(env), extra_headers=[("Origin", EXPECTED_ORIGIN)]
    )
    assert response.status_code == 400
    assert events(capsys)[0]["detail"] == "origin_mismatch"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"device_id": "unknown-host"},
        {"registration_token": "wrong-token"},
        {"registration_token": ""},
        {"device_id": ""},
        {"content": b"device_id=lab-host-01"},
        {"content": b"garbage"},
        {"content_type": "application/json"},
    ],
)
def test_registration_refusals(env, alice, capsys, kwargs):
    response = start_login(alice, **kwargs)
    assert response.status_code == 403
    assert "device not registered" in response.text
    assert alice.cookies.get(LOGIN_COOKIE) is None
    assert env.keycloak.token_requests == []
    assert events(capsys)[0]["event"] == "login_refused"


def test_revoked_device_is_refused(monkeypatch, signing_key, capsys):
    revoked = make_env(monkeypatch, signing_key, registry_status="revoked")
    try:
        response = start_login(browser(revoked))
        assert response.status_code == 403
        assert events(capsys)[0]["event"] == "login_refused"
    finally:
        asyncio.run(revoked.keycloak_client.aclose())


def test_origin_precedes_registration(env, monkeypatch, capsys):
    spy = Mock(wraps=login_module.is_registered_device)
    monkeypatch.setattr(login_module, "is_registered_device", spy)
    response = start_login(browser(env), origin="http://evil.example", registration_token="wrong")
    assert response.status_code == 400
    spy.assert_not_called()
    assert events(capsys)[0]["event"] == "login_csrf_failed"


def test_failed_registration_preserves_pending_transaction(env, alice):
    state, code = begin(env, alice)
    assert start_login(alice, registration_token="wrong").status_code == 403
    assert do_callback(alice, f"code={code}&state={state}").status_code == 200


# C. browser binding and transaction security
def test_browser_without_cookie_cannot_use_anothers_state(env):
    alice, mallory = browser(env), browser(env)
    state, code = begin(env, alice)
    assert do_callback(mallory, f"code={code}&state={state}").status_code == 400
    assert mallory.cookies.get(SESSION_COOKIE) is None
    assert do_callback(alice, f"code={code}&state={state}").status_code == 200


def test_browser_with_own_cookie_and_foreign_state(env):
    alice, mallory = browser(env), browser(env)
    alice_state, alice_code = begin(env, alice)
    mallory_state, mallory_code = begin(env, mallory)
    cookie = mallory.cookies[LOGIN_COOKIE]

    assert do_callback(mallory, f"code={mallory_code}&state={alice_state}").status_code == 400
    assert do_callback(mallory, f"code={mallory_code}&state={mallory_state}", cookie).status_code == 400
    assert not env.keycloak.token_requests
    assert do_callback(alice, f"code={alice_code}&state={alice_state}").status_code == 200


@pytest.mark.parametrize(
    "query_template",
    [
        "code={code}",
        "code={code}&state=wrong-state",
        "code={code}&state={state}&state={state}",
        "state={state}",
        "code={code}&state={state}&error=access_denied",
    ],
)
def test_invalid_callback_consumes_the_transaction(env, alice, query_template):
    state, code = begin(env, alice)
    cookie = alice.cookies[LOGIN_COOKIE]
    first = do_callback(alice, query_template.format(code=code, state=state))
    assert first.status_code == 400
    assert do_callback(alice, f"code={code}&state={state}", cookie).status_code == 400
    assert not env.keycloak.token_requests


def test_expired_transaction_cannot_complete(env, alice):
    state, code = begin(env, alice)
    env.clock.advance(120.0)
    assert do_callback(alice, f"code={code}&state={state}").status_code == 400
    assert env.keycloak.token_requests == []


def test_replayed_callback_creates_no_second_session(env, alice):
    state, code = begin(env, alice)
    cookie = alice.cookies[LOGIN_COOKIE]
    assert do_callback(alice, f"code={code}&state={state}").status_code == 200
    assert do_callback(alice, f"code={code}&state={state}", cookie).status_code == 400
    assert len(env.keycloak.token_requests) == 1
    assert env.create.call_count == 1


def test_supersession_consumes_the_new_transaction_on_old_state(env):
    alice, other = browser(env), browser(env)
    old_state, old_code = begin(env, alice)
    old_cookie = alice.cookies[LOGIN_COOKIE]
    other_state, other_code = begin(env, other)

    new_state, new_code = begin(env, alice)
    new_cookie = alice.cookies[LOGIN_COOKIE]
    assert do_callback(browser(env), f"code={old_code}&state={old_state}", old_cookie).status_code == 400
    assert do_callback(alice, f"code={new_code}&state={old_state}").status_code == 400
    assert do_callback(alice, f"code={new_code}&state={new_state}", new_cookie).status_code == 400
    assert not env.keycloak.token_requests

    assert do_callback(other, f"code={other_code}&state={other_state}").status_code == 200


# D. PKCE and exchange continuity
def test_exchange_continuity_and_client_authentication(env, alice):
    start = start_login(alice)
    state, code = env.keycloak.arm(start)
    challenge = parse_qs(urlsplit(start.headers["location"]).query)["code_challenge"][0]
    query = f"code={code}&state={state}&token_url=https://other.example"
    assert do_callback(alice, query).status_code == 200

    request = env.keycloak.token_requests[0]
    assert len(env.keycloak.token_requests) == 1
    assert request.method == "POST"
    assert str(request.url) == TOKEN_URL
    form = parse_qs(request.content.decode())
    assert generate_code_challenge(form["code_verifier"][0]) == challenge
    assert form["redirect_uri"] == [CALLBACK_URI]
    assert form["code"] == [code]
    scheme, _, encoded = request.headers["authorization"].partition(" ")
    assert scheme == "Basic"
    assert base64.b64decode(encoded).decode() == f"{LAB_CLIENT}:{LAB_SECRET}"
    assert "client_secret" not in request.content.decode()


def test_invalid_authorization_code_is_rejected(env, alice):
    state, _ = begin(env, alice)
    assert do_callback(alice, f"code=not-the-issued-code&state={state}").status_code == 400
    env.create.assert_not_called()


def test_pkce_mismatch_is_rejected_by_keycloak(env, alice):
    state, code = begin(env, alice)
    wrong = generate_code_challenge(generate_code_verifier())
    env.keycloak.codes[code] = (wrong, env.keycloak.codes[code][1])
    assert do_callback(alice, f"code={code}&state={state}").status_code == 400
    assert len(env.keycloak.token_requests) == 1
    env.create.assert_not_called()


@pytest.mark.parametrize(
    "error", [httpx.ConnectTimeout("connect"), httpx.ReadTimeout("read"), httpx.ConnectError("refused")]
)
def test_token_endpoint_transport_failure(env, alice, error):
    state, code = begin(env, alice)
    env.keycloak.transport_error = error
    response = do_callback(alice, f"code={code}&state={state}")
    assert response.status_code == 503
    assert "identity service unavailable" in response.text
    assert alice.cookies.get(SESSION_COOKIE) is None
    env.create.assert_not_called()


@pytest.mark.parametrize(
    "override",
    [
        httpx.Response(200, content=b"{not json"),
        httpx.Response(200, json={"id_token": "only-id"}),
        httpx.Response(200, json={"access_token": "only-access"}),
    ],
)
def test_malformed_token_response(env, alice, override):
    state, code = begin(env, alice)
    env.keycloak.response_override = override
    response = do_callback(alice, f"code={code}&state={state}")
    assert response.status_code == 400
    env.create.assert_not_called()


def test_fresh_login_succeeds_after_rejected_exchange(env, alice):
    state, code = begin(env, alice)
    env.keycloak.transport_error = httpx.ConnectError("refused")
    assert do_callback(alice, f"code={code}&state={state}").status_code == 503
    env.keycloak.transport_error = None
    complete_login(env, alice)


# E. token validation through the real callback
@pytest.mark.parametrize(
    "identity,access,status",
    [
        ({"nonce": "wrong-nonce"}, {}, 400),
        ({"iss": "http://evil/realms/ztx"}, {}, 400),
        ({}, {"iss": "http://evil/realms/ztx"}, 400),
        ({"aud": PEP_CLIENT}, {}, 400),
        ({}, {"aud": LAB_CLIENT}, 400),
        ({"aud": [LAB_CLIENT, PEP_CLIENT]}, {}, 400),
        ({"exp": NOW - 3600}, {}, 400),
        ({}, {"exp": NOW - 3600}, 400),
        ({"sub": "mallory-id"}, {}, 400),
        ({}, {"device_trusted": DROP}, 400),
        ({}, {"device_trusted": False}, 400),
        ({}, {"device_trusted": "true"}, 400),
    ],
)
def test_token_validation_failures(env, alice, capsys, identity, access, status):
    state, code = begin(env, alice)
    env.keycloak.id_overrides = identity
    env.keycloak.access_overrides = access
    query = f"code={code}&state={state}"
    cookie = alice.cookies[LOGIN_COOKIE]
    # Replay the original cookie to check one-time server-side consumption.
    for attempt in range(2):
        response = do_callback(alice, query, cookie if attempt else None)
        assert response.status_code == (400 if attempt else status)
        assert alice.cookies.get(SESSION_COOKIE) is None
        env.create.assert_not_called()
        record, = events(capsys)
        assert record["event"] == "callback_rejected"
        assert record["request_id"] == response.headers["x-request-id"]
        if attempt:
            assert record["detail"] == "correlation_invalid"
    assert len(env.keycloak.token_requests) == 1


@pytest.mark.parametrize("target", ["id_token", "access_token"])
def test_invalid_signature_is_rejected(env, alice, rogue_key, target):
    state, code = begin(env, alice)
    env.keycloak.keys[target] = rogue_key


    assert do_callback(alice, f"code={code}&state={state}").status_code == 400
    assert len(env.keycloak.token_requests) == 1
    env.create.assert_not_called()


def test_jwks_unavailable_is_reported_as_503(env, alice, capsys):
    state, code = begin(env, alice)
    env.jwks_state["unavailable"] = True
    response = do_callback(alice, f"code={code}&state={state}")
    assert response.status_code == 503
    env.create.assert_not_called()
    assert events(capsys)[0]["reason"] == "identity service unavailable"


def test_multi_audience_access_token_containing_pep_is_accepted(env, alice):
    state, code = begin(env, alice)
    env.keycloak.access_overrides = {"aud": ["account", PEP_CLIENT]}
    assert do_callback(alice, f"code={code}&state={state}").status_code == 200


# F. session lifetime
def test_session_lifetime_uses_verified_access_exp(env, alice):
    env.keycloak.expires_in = 9999
    env.keycloak.id_overrides = {"exp": NOW + 600}
    response = complete_login(env, alice)
    assert response.status_code == 200
    session = env.sessions.resolve(alice.cookies.get(SESSION_COOKIE))
    assert session.expires_at == NOW + 300
    assert "max-age=300" in cookie_directive(response, SESSION_COOKIE)
    assert SESSION_MAX_AGE_SECONDS == 300


def test_shorter_remaining_lifetime_shortens_the_cookie(env, alice):
    state, code = begin(env, alice)
    env.keycloak.access_overrides = {"exp": NOW + 300}
    env.clock.advance(100.0)
    response = do_callback(alice, f"code={code}&state={state}")
    assert response.status_code == 200
    assert "max-age=200" in cookie_directive(response, SESSION_COOKIE)


@pytest.mark.parametrize("elapsed,alive", [(299.0, True), (300.0, False), (301.0, False)])
def test_session_expiry_boundaries(env, alice, elapsed, alive):
    complete_login(env, alice)
    session_id = alice.cookies.get(SESSION_COOKIE)
    env.clock.advance(elapsed)
    assert resolves(env, session_id) is alive
    assert len(env.keycloak.token_requests) == 1


def test_expired_session_logout_returns_401(env, alice):
    complete_login(env, alice)
    csrf = env.rendered[0]
    env.clock.advance(300.0)
    assert logout(alice, csrf).status_code == 401


def test_fresh_login_after_session_expiry(env, alice):
    complete_login(env, alice)
    env.clock.advance(300.0)
    response = complete_login(env, alice)
    assert response.status_code == 200
    assert env.sessions.resolve(alice.cookies.get(SESSION_COOKIE)).expires_at == NOW + 600


# G. CSRF and logout
@pytest.mark.parametrize("mode", ["missing", "wrong", "duplicate", "foreign"])
def test_failed_logout_preserves_the_session(env, capsys, mode):
    alice, other = browser(env), browser(env)
    complete_login(env, alice)
    complete_login(env, other)
    session_id = alice.cookies.get(SESSION_COOKIE)
    csrf = env.rendered[0]

    supplied = {"missing": None, "wrong": "wrong-token",
                "duplicate": [csrf, csrf], "foreign": env.rendered[1]}[mode]
    response = logout(alice, supplied)
    assert response.status_code == 400
    assert "csrf validation failed" in response.text
    assert cookie_directive(response, SESSION_COOKIE) is None
    assert alice.cookies[SESSION_COOKIE] == session_id
    assert resolves(env, session_id) is True
    assert events(capsys)[0]["event"] == "logout_csrf_failed"

    assert logout(alice, csrf).status_code == 204
    assert resolves(env, other.cookies.get(SESSION_COOKIE)) is True


def test_logout_does_not_contact_keycloak(env, alice):
    complete_login(env, alice)
    before = len(env.keycloak.token_requests)
    assert logout(alice, env.rendered[0]).status_code == 204
    assert len(env.keycloak.token_requests) == before
    assert env.keycloak.introspection_requests == []


def test_logout_response_contains_no_credentials(env, alice):
    complete_login(env, alice)
    session = env.sessions.resolve(alice.cookies.get(SESSION_COOKIE))
    response = logout(alice, env.rendered[0])
    rendered = response.text + str(response.headers)
    assert session.access_token not in rendered
    assert LAB_SECRET not in rendered


# H. protected-request handoff
def test_verified_claims_feed_the_policy_input(env, alice):
    complete_login(env, alice)
    session = env.sessions.resolve(alice.cookies.get(SESSION_COOKIE))
    claims = verify_access_token(
        session.access_token, jwks_client=env.jwks, issuer=ISSUER,
        audience=PEP_CLIENT, leeway_seconds=30,
    )
    assert claims["preferred_username"] == "alice"
    assert extract_roles(claims) == ["service_a_user"]
    assert extract_device_trusted(claims) is True

    resource, action = map_request("a", "GET")
    assert build_trusted_input(claims, resource=resource, action=action, hour=10) == {
        "subject": {"user": "alice", "roles": ["service_a_user"]},
        "resource": "service-a", "action": "read",
        "context": {"device_trusted": True, "hour": 10},
    }


def test_introspection_of_the_stored_session_token(env, alice):
    complete_login(env, alice)
    token = env.sessions.resolve(alice.cookies.get(SESSION_COOKIE)).access_token

    async def introspect():
        return await check_active(
            env.keycloak_client, introspection_url=INTROSPECTION_URL,
            client_id=PEP_CLIENT, client_secret=PEP_SECRET, token=token,
            timeout_seconds=2.0,
        )

    assert asyncio.run(introspect()) is None
    env.keycloak.active = False
    with pytest.raises(SessionNotActive):
        asyncio.run(introspect())
    env.keycloak.introspection_error = httpx.ConnectError("refused")
    with pytest.raises(IdentityUnavailable):
        asyncio.run(introspect())
    assert len(env.keycloak.token_requests) == 1
    assert len(env.keycloak.introspection_requests) == 3


# I. authentication-event boundaries
@pytest.mark.parametrize(
    "trigger,event,reason",
    [
        ("origin", "login_csrf_failed", "csrf validation failed"),
        ("registration", "login_refused", "device not registered"),
        ("callback", "callback_rejected", "login transaction invalid"),
        ("logout_csrf", "logout_csrf_failed", "csrf validation failed"),
    ],
)
def test_event_shape_and_request_id(env, alice, capsys, trigger, event, reason):
    if trigger == "origin":
        response = start_login(alice, origin="http://evil.example")
    elif trigger == "registration":
        response = start_login(alice, registration_token="wrong")
    elif trigger == "callback":
        start = start_login(alice)
        state, code = env.keycloak.arm(start)
        response = do_callback(alice, f"code={code}&state=wrong")
    else:
        complete_login(env, alice)
        capsys.readouterr()
        response = logout(alice, "wrong-token")

    recorded = events(capsys)
    assert len(recorded) == 1
    record = recorded[0]
    assert record["event"] == event and record["reason"] == reason
    assert TS_SHAPE.fullmatch(record["ts"])
    assert REQUEST_ID_SHAPE.fullmatch(record["request_id"])
    assert record["request_id"] == response.headers["x-request-id"]
    details = {"origin": "origin_mismatch", "registration": "device_not_registered",
               "callback": "state_mismatch", "logout_csrf": "csrf_mismatch"}
    assert record["detail"] == details[trigger]
    assert "username" not in record


def test_authentication_endpoints_reach_no_other_boundary(env, monkeypatch):
    import app.api.audit_gate as gate
    import app.audit.writer as writer
    import app.pa as pa
    import app.policy as policy
    import app.api.forwarding as forwarding

    forbidden = Mock(side_effect=AssertionError("unexpected external call"))

    for target, name in [
        (gate, "write_audit"), (gate, "record_terminal_audit"),
        (writer, "write_audit"), (pa, "request_access"),
        (policy, "query_opa"), (pa, "query_opa"),
        (forwarding, "forward_request"),
    ]:
        original = getattr(target, name)
        for module in (login_module, logout_module, oidc):
            for alias, value in list(vars(module).items()):
                if value is original:
                    monkeypatch.setattr(module, alias, forbidden)
        monkeypatch.setattr(target, name, forbidden)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)

    alice = browser(env)
    complete_login(env, alice)
    assert logout(alice, env.rendered[0]).status_code == 204
    forbidden.assert_not_called()


def test_events_never_leak_credentials(env, alice, capsys):
    state, code = begin(env, alice)
    assert do_callback(alice, f"code={code}&state={state}").status_code == 200
    assert logout(alice, "wrong-token").status_code == 400
    rendered = capsys.readouterr().err
    assert "logout_csrf_failed" in rendered
    for secret in (LAB_SECRET, REG_TOKEN, code, state, alice.cookies[SESSION_COOKIE],
                   env.rendered[0], *env.keycloak.issued.values()):
        assert secret not in rendered


# J. Keycloak logout handoff
def test_logout_url_is_public_and_carries_no_secrets(env, alice):
    complete_login(env, alice)
    session_id = alice.cookies.get(SESSION_COOKIE)
    token = env.sessions.resolve(session_id).access_token
    assert logout(alice, env.rendered[0]).status_code == 204

    url = build_logout_url(issuer=ISSUER, client_id=LAB_CLIENT)
    assert url == LOGOUT_URL
    parts = urlsplit(url)
    assert parts.netloc == "localhost:8080"
    assert parts.path == "/realms/ztx/protocol/openid-connect/logout"
    assert parse_qs(parts.query) == {"client_id": [LAB_CLIENT]}
    for secret in (token, LAB_SECRET, REG_TOKEN, session_id, env.rendered[0]):
        assert secret not in url
    assert "id_token_hint" not in url
