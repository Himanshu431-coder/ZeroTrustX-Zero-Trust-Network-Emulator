"""Tests for trusted login initiation and callback handling.

ASGITransport drives the router; MockTransport stands in for the Keycloak token
endpoint. Locally generated RSA keys, injected clocks, no live services.
"""

import asyncio
import hashlib
import json
import re
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode, urlsplit
from base64 import b64decode

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from jwt import PyJWKClient

from app.auth import (
    create_login_router,
    is_registered_device,
    log_auth_event,
    parse_device_registry,
)
from app.auth import login as login_module
from app.auth import LoginTransactionStore, SessionStore, generate_code_challenge, oidc
from app.auth.login import LOGIN_COOKIE, SESSION_COOKIE
from app.security import tokens as security_tokens
from app.security.tokens import build_jwks_client

BASE = "http://localhost:8000"
ORIGIN = "http://localhost:8000"
CALLBACK = "http://localhost:8000/auth/callback"
AUTH_URL = "http://localhost:8080/realms/ztx/protocol/openid-connect/auth"
TOKEN_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token"
JWKS_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/certs"
ISSUER = "http://localhost:8080/realms/ztx"
LAB_CLIENT = "ztx-lab-device"
PEP_CLIENT = "ztx-pep"
SECRET = "synthetic-client-secret"
DEVICE_ID = "lab-host-01"
REG_TOKEN = "synthetic-registration-token"
NOW = 1_800_000_000
KID = "test-key-1"
CODE = "synthetic-authorization-code"
DROP = object()

class FakeClock:
    def __init__(self, now):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds

@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def jwk_entry(private_key):
    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    entry.update({"kid": KID, "use": "sig", "alg": "RS256"})
    return entry

def make_token(private_key, payload):
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": KID})

def access_claims(**overrides):
    payload = {
        "iss": ISSUER, "sub": "alice-id", "aud": PEP_CLIENT,
        "exp": NOW + 300, "iat": NOW, "preferred_username": "alice",
        "realm_access": {"roles": ["service_a_user"]}, "device_trusted": True,
    }
    return _apply(payload, overrides)

def id_claims(nonce, /, **overrides):
    payload = {
        "iss": ISSUER, "sub": "alice-id", "aud": LAB_CLIENT,
        "exp": NOW + 300, "iat": NOW, "nonce": nonce,
    }
    return _apply(payload, overrides)

def _apply(payload, overrides):
    for name, value in overrides.items():
        if value is DROP:
            payload.pop(name, None)
        else:
            payload[name] = value
    return payload

def make_env(monkeypatch, key, *, secure_cookies=False, render=None, registry_status="active"):
    clock = FakeClock(NOW)
    monkeypatch.setattr(oidc, "time", SimpleNamespace(time=clock))
    monkeypatch.setattr(security_tokens, "time", SimpleNamespace(time=clock))

    jwks = build_jwks_client(
        JWKS_URL, timeout_seconds=2, lifespan_seconds=300, cooldown_seconds=30
    )

    def fake_fetch(self):
        self._last_successful_fetch = time.monotonic()
        return {"keys": [jwk_entry(key)]}

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)

    digest = hashlib.sha256(REG_TOKEN.encode("utf-8")).hexdigest()
    registry = parse_device_registry(json.dumps([{
        "device_id": DEVICE_ID, "token_hash": digest,
        "status": registry_status, "registered_at": "2026-12-18T09:00:00Z",
    }]))

    transactions = LoginTransactionStore(clock=clock)
    sessions = SessionStore(clock=clock)

    endpoint = {"body": None, "status": 200, "error": None}
    exchange_calls = []

    def token_handler(request):
        exchange_calls.append(request)
        if endpoint["error"] is not None:
            raise endpoint["error"]
        return httpx.Response(endpoint["status"], json=endpoint["body"])

    token_client = httpx.AsyncClient(transport=httpx.MockTransport(token_handler))
    rendered = []

    def render_ui(csrf_token):
        rendered.append(csrf_token)
        if render is not None:
            return render(csrf_token)
        return f"<!doctype html><p>signed in</p><span>{csrf_token}</span>"

    app = FastAPI()
    app.include_router(create_login_router(
        http=token_client, jwks_client=jwks, device_registry=registry,
        transactions=transactions, sessions=sessions,
        expected_origin=ORIGIN, authorization_url=AUTH_URL, token_url=TOKEN_URL,
        issuer=ISSUER, callback_uri=CALLBACK,
        lab_device_client_id=LAB_CLIENT, lab_device_client_secret=SECRET,
        pep_client_id=PEP_CLIENT, secure_cookies=secure_cookies, render_ui=render_ui,
    ))

    return SimpleNamespace(
        app=app, clock=clock, transactions=transactions, sessions=sessions,
        registry=registry, endpoint=endpoint, exchange_calls=exchange_calls,
        rendered=rendered, key=key, token_client=token_client,
    )

@pytest.fixture
def env(monkeypatch, key):
    environment = make_env(monkeypatch, key)
    yield environment
    asyncio.run(environment.token_client.aclose())

def send(env, method, path, **kwargs):
    async def scenario():
        transport = httpx.ASGITransport(app=env.app)
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
            return await client.request(method, path, follow_redirects=False, **kwargs)
    return asyncio.run(scenario())

def do_login(env, *, origin=ORIGIN, device_id=DEVICE_ID, token=REG_TOKEN,
             cookies=None, body=None, content_type="application/x-www-form-urlencoded",
             extra_headers=None):
    headers = {}
    if origin is not None:
        headers["Origin"] = origin
    if content_type is not None:
        headers["Content-Type"] = content_type
    if cookies:
        headers["Cookie"] = cookies
    if extra_headers:
        headers = list(headers.items()) + list(httpx.Headers(extra_headers).multi_items())
    payload = urlencode({"device_id": device_id, "registration_token": token}) if body is None else body

    return send(env, "POST", "/auth/login", content=payload, headers=headers)

def do_callback(env, query, cookie=None):
    headers = {"Cookie": f"{LOGIN_COOKIE}={cookie}"} if cookie else {}
    response = send(env, "GET", f"/auth/callback?{query}", headers=headers)
    deletion = cookie_directive(response, LOGIN_COOKIE).lower()
    assert "max-age=0" in deletion and "path=/auth" in deletion
    assert response.headers["cache-control"] == "no-store"
    if response.status_code != 200:
        assert cookie_directive(response, SESSION_COOKIE) is None
    return response

def begin(env, **kwargs):
    response = do_login(env, **kwargs)
    return response, response.cookies.get(LOGIN_COOKIE)

def set_tokens(env, nonce, *, access=None, identity=None):
    env.endpoint["body"] = {
        "access_token": make_token(env.key, access_claims(**(access or {}))),
        "id_token": make_token(env.key, id_claims(nonce, **(identity or {}))),
        "expires_in": 300,
        "refresh_token": "must-be-discarded",
    }

def state_of(response):
    return parse_qs(urlsplit(response.headers["location"]).query)["state"][0]

def start_flow(env):
    response, cookie = begin(env)
    query = parse_qs(urlsplit(response.headers["location"]).query)
    return cookie, query["state"][0], query["nonce"][0]

def succeed(env, *, access=None, identity=None):
    cookie, state, nonce = start_flow(env)
    set_tokens(env, nonce, access=access, identity=identity)
    return cookie, state, do_callback(env, f"code={CODE}&state={state}", cookie)

def events(capsys):
    return [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]

def cookie_directive(response, name):
    for value in response.headers.get_list("set-cookie"):
        if value.lower().startswith(name.lower() + "="):
            return value
    return None

# LOGIN INITIATION
def test_registered_device_gets_a_redirect(env):
    response, cookie = begin(env)
    assert response.status_code == 303
    assert cookie
    assert response.headers["cache-control"] == "no-store"
    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["x-request-id"])

def test_authorization_url_carries_every_required_parameter(env):
    response, _ = begin(env)
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == AUTH_URL
    query = parse_qs(location.query)
    assert query["client_id"] == [LAB_CLIENT]
    assert query["response_type"] == ["code"]
    assert query["scope"] == ["openid profile"]
    assert query["redirect_uri"] == [CALLBACK]
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["state"][0]) == 43
    assert len(query["nonce"][0]) == 43
    assert len(query["code_challenge"][0]) == 43

def test_redirect_contains_no_confidential_material(env):
    response, cookie = begin(env)
    location = response.headers["location"]
    for secret in (SECRET, REG_TOKEN, cookie):
        assert secret not in location
    assert "code_verifier" not in location
    assert "client_secret" not in location

def test_correlation_cookie_attributes(env):
    response, _ = begin(env)
    directive = cookie_directive(response, LOGIN_COOKIE).lower()
    assert "httponly" in directive
    assert "samesite=lax" in directive
    assert "path=/auth" in directive
    assert "max-age=120" in directive
    assert "domain" not in directive
    assert "secure" not in directive

def test_secure_cookie_mode(monkeypatch, key):
    secure_env = make_env(monkeypatch, key, secure_cookies=True)
    response, _ = begin(secure_env)
    assert "secure" in cookie_directive(response, LOGIN_COOKIE).lower()

@pytest.mark.parametrize("origin", [None, "http://evil.example", "http://localhost:8000/", "null"])
def test_origin_failures(env, capsys, origin):
    response = do_login(env, origin=origin)
    assert response.status_code == 400
    assert "csrf validation failed" in response.text
    recorded = events(capsys)
    assert len(recorded) == 1
    assert recorded[0]["event"] == "login_csrf_failed"

def test_duplicate_origin_is_rejected(env, capsys):
    response = do_login(env, extra_headers={"Origin": ORIGIN})
    assert response.status_code == 400
    assert events(capsys)[0]["detail"] == "origin_mismatch"

def test_origin_is_checked_before_body_and_registration(env, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("registration must not run on an Origin failure")

    monkeypatch.setattr(login_module, "is_registered_device", forbidden)
    monkeypatch.setattr(login_module.Request, "body", forbidden)
    response = do_login(env, origin="http://evil.example", body=b"not-a-form")
    assert response.status_code == 400
    assert events(capsys)[0]["event"] == "login_csrf_failed"

@pytest.mark.parametrize(
    "kwargs",
    [
        {"token": "wrong-token"},
        {"device_id": "unknown-host"},
        {"device_id": ""},
        {"token": ""},
        {"body": b"device_id=lab-host-01"},
        {"body": b"registration_token=x"},
        {"body": b"device_id=a&device_id=b&registration_token=c"},
        {"body": b"device_id=lab-host-01&registration_token=x&extra=1"},
        {"body": b"garbage"},
        {"body": b"\xff\xfe"},
        {"content_type": "application/json"},
    ],
)
def test_registration_refusals(env, capsys, kwargs):
    response = do_login(env, **kwargs)
    assert response.status_code == 403
    assert "device not registered" in response.text
    assert cookie_directive(response, LOGIN_COOKIE) is None
    assert "location" not in response.headers
    assert events(capsys)[0]["event"] == "login_refused"

def test_revoked_device_is_refused(monkeypatch, key, capsys):
    revoked = make_env(monkeypatch, key, registry_status="revoked")
    response = do_login(revoked)
    assert response.status_code == 403
    assert events(capsys)[0]["event"] == "login_refused"

def test_refusal_creates_no_transaction(env):
    do_login(env, token="wrong")
    assert env.transactions._pending == {}

def test_supersession_replaces_only_the_supplied_browser(env):
    first_response, first_cookie = begin(env)
    other_response, other_cookie = begin(env)
    replacement, new_cookie = begin(env, cookies=f"{LOGIN_COOKIE}={first_cookie}")
    assert replacement.status_code == 303
    assert new_cookie != first_cookie
    keys = set(env.transactions._pending)
    assert hashlib.sha256(first_cookie.encode()).hexdigest() not in keys
    assert hashlib.sha256(other_cookie.encode()).hexdigest() in keys
    assert hashlib.sha256(new_cookie.encode()).hexdigest() in keys

# CALLBACK CORRELATION
def test_successful_browser_bound_callback(env):
    _, _, response = succeed(env)
    assert response.status_code == 200
    assert cookie_directive(response, SESSION_COOKIE)
    assert env.rendered

@pytest.mark.parametrize(
    "query,cookie_mode,detail",
    [
        (f"code={CODE}", "missing", "correlation_missing"),
        (f"code={CODE}", "unknown", "correlation_invalid"),
        ("", "valid", "state_missing"),
        (f"code={CODE}&state=wrong", "valid", "state_mismatch"),
        (f"code={CODE}&state=a&state=b", "valid", "state_missing"),
        ("state=PLACEHOLDER", "valid", "callback_parameters_invalid"),
        (f"code={CODE}&code=second&state=PLACEHOLDER", "valid", "callback_parameters_invalid"),
        (f"code={CODE}&state=PLACEHOLDER&error=access_denied", "valid", "callback_parameters_invalid"),
        (f"code=%20&state=PLACEHOLDER", "valid", "callback_parameters_invalid"),
    ],
)
def test_callback_rejections_clear_the_cookie(env, capsys, query, cookie_mode, detail):
    cookie, state, _ = start_flow(env)
    query = query.replace("PLACEHOLDER", state)
    supplied = {"missing": None, "unknown": "unknown-cookie", "valid": cookie}[cookie_mode]
    response = do_callback(env, query, supplied)
    assert response.status_code == 400
    assert env.exchange_calls == []
    assert "login transaction invalid" in response.text
    assert cookie_directive(response, SESSION_COOKIE) is None
    directive = cookie_directive(response, LOGIN_COOKIE).lower()
    assert "path=/auth" in directive and "max-age=0" in directive
    recorded = events(capsys)
    assert len(recorded) == 1
    assert recorded[0]["event"] == "callback_rejected"
    assert recorded[0]["detail"] == detail

def test_invalid_parameters_still_consume_the_transaction(env):
    cookie, state, _ = start_flow(env)
    do_callback(env, f"state={state}", cookie)
    assert env.transactions._pending == {}
    assert env.exchange_calls == []

def test_duplicate_state_consumes_without_accepting_either(env):
    cookie, state, _ = start_flow(env)
    do_callback(env, f"code={CODE}&state={state}&state={state}", cookie)
    assert env.transactions._pending == {}
    set_tokens(env, state)
    assert do_callback(env, f"code={CODE}&state={state}", cookie).status_code == 400

def test_expired_transaction_is_rejected(env):
    cookie, state, _ = start_flow(env)
    env.clock.advance(120.0)
    response = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert response.status_code == 400
    assert env.exchange_calls == []

def test_replayed_callback_is_rejected(env):
    cookie, state, first = succeed(env)
    assert first.status_code == 200
    second = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert second.status_code == 400
    assert len(env.exchange_calls) == 1

def test_cross_browser_replay_does_not_touch_the_victim(env):
    victim_login, victim_cookie = begin(env)
    victim_state = state_of(victim_login)
    _, attacker_cookie = begin(env)
    response = do_callback(env, f"code={CODE}&state={victim_state}", attacker_cookie)
    assert response.status_code == 400
    set_tokens(env, parse_qs(urlsplit(victim_login.headers["location"]).query)["nonce"][0])
    assert do_callback(env, f"code={CODE}&state={victim_state}", victim_cookie).status_code == 200

def test_missing_cookie_never_consumes_another_browser(env):
    cookie, state, _ = start_flow(env)
    assert do_callback(env, f"code={CODE}&state={state}", None).status_code == 400
    assert hashlib.sha256(cookie.encode()).hexdigest() in env.transactions._pending

# EXCHANGE AND VERIFICATION
def test_exchange_arguments_are_exact(env):
    login_response, cookie = begin(env)
    params = parse_qs(urlsplit(login_response.headers["location"]).query)
    set_tokens(env, params["nonce"][0])
    response = do_callback(env, f"code={CODE}&state={params['state'][0]}", cookie)
    assert response.status_code == 200
    request = env.exchange_calls[0]
    assert len(env.exchange_calls) == 1
    assert request.method == "POST"
    assert str(request.url) == TOKEN_URL
    form = parse_qs(request.content.decode())
    assert form["grant_type"] == ["authorization_code"]
    assert form["code"] == [CODE]
    assert form["redirect_uri"] == [CALLBACK]
    assert generate_code_challenge(form["code_verifier"][0]) == params["code_challenge"][0]
    scheme, encoded = request.headers["authorization"].split(" ", 1)
    assert scheme == "Basic"
    assert b64decode(encoded).decode() == f"{LAB_CLIENT}:{SECRET}"
    assert "client_secret" not in request.content.decode()

def test_stored_verifier_and_nonce_are_used(env, monkeypatch):
    seen = {}
    real_id = login_module.verify_id_token

    def spy(token, **kwargs):
        seen.update(kwargs)
        return real_id(token, **kwargs)

    monkeypatch.setattr(login_module, "verify_id_token", spy)
    cookie, state, _ = start_flow(env)
    record = env.transactions._pending[hashlib.sha256(cookie.encode()).hexdigest()]
    verifier, nonce = record.code_verifier, record.nonce
    set_tokens(env, nonce)
    assert do_callback(env, f"code={CODE}&state={state}", cookie).status_code == 200
    assert seen["expected_nonce"] == nonce
    assert seen["client_id"] == LAB_CLIENT
    assert parse_qs(env.exchange_calls[0].content.decode())["code_verifier"] == [verifier]

def test_verification_runs_in_a_worker_thread(env, monkeypatch):
    import threading
    main_thread = threading.get_ident()
    threads = []
    def spy(real):
        def wrapped(token, **kwargs):
            threads.append(threading.get_ident())
            return real(token, **kwargs)
        return wrapped

    for name in ("verify_id_token", "verify_access_token"):
        monkeypatch.setattr(login_module, name, spy(getattr(login_module, name)))
    assert succeed(env)[2].status_code == 200
    assert len(threads) == 2 and all(t != main_thread for t in threads)

@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectTimeout("connect"),
        httpx.ReadTimeout("read"),
        httpx.ConnectError("refused"),
    ],
)
def test_token_endpoint_unavailable(env, capsys, error):
    cookie, state, _ = start_flow(env)
    env.endpoint["error"] = error
    response = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert response.status_code == 503
    assert "identity service unavailable" in response.text
    assert events(capsys)[0]["reason"] == "identity service unavailable"

@pytest.mark.parametrize("status", [400, 401, 500, 503])
def test_token_endpoint_rejection(env, status):
    cookie, state, _ = start_flow(env)
    env.endpoint["status"] = status
    env.endpoint["body"] = {"error": "invalid_grant"}
    response = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert response.status_code == (503 if status in (500, 503) else 400)
    assert cookie_directive(response, SESSION_COOKIE) is None

@pytest.mark.parametrize(
    "identity",
    [
        {"iss": "http://evil/realms/ztx"},
        {"aud": PEP_CLIENT},
        {"aud": [LAB_CLIENT, PEP_CLIENT]},
        {"azp": "someone-else"},
        {"sub": DROP},
        {"iat": NOW + 3600},
        {"exp": NOW - 3600},
        {"nonce": "wrong-nonce"},
    ],
)
def test_invalid_id_tokens_are_rejected(env, identity):
    _, _, response = succeed(env, identity=identity)
    assert response.status_code == 400
    assert cookie_directive(response, SESSION_COOKIE) is None
    assert not env.sessions._sessions

def test_invalid_id_token_signature_is_rejected(env, key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cookie, state, nonce = start_flow(env)
    env.endpoint["body"] = {
        "access_token": make_token(key, access_claims()),
        "id_token": make_token(other, id_claims(nonce)),
    }
    assert do_callback(env, f"code={CODE}&state={state}", cookie).status_code == 400

@pytest.mark.parametrize(
    "access",
    [
        {"aud": LAB_CLIENT},
        {"iss": "http://evil/realms/ztx"},
        {"exp": NOW - 3600},
        {"preferred_username": DROP},
        {"sub": "mallory-id"},
        {"device_trusted": False},
        {"device_trusted": "true"},
        {"device_trusted": DROP},
    ],
)
def test_invalid_access_tokens_are_rejected(env, access):
    _, _, response = succeed(env, access=access)
    assert response.status_code == 400
    assert not env.sessions._sessions

def test_access_token_uses_the_pep_audience(env):
    _, _, response = succeed(env, access={"aud": ["account", PEP_CLIENT]})
    assert response.status_code == 200

# SESSION AND RESPONSE
def test_session_stores_the_verified_access_token_and_expiry(env):
    _, _, response = succeed(env)
    assert response.status_code == 200
    stored = next(iter(env.sessions._sessions.values()))
    assert stored.expires_at == NOW + 300
    assert stored.access_token == env.endpoint["body"]["access_token"]
    assert "id_token" not in stored.__dict__

def test_session_lifetime_is_capped_by_token_expiry(env):
    cookie, state, nonce = start_flow(env)
    env.clock.advance(100.0)
    set_tokens(env, nonce)
    response = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert response.status_code == 200
    assert "max-age=200" in cookie_directive(response, SESSION_COOKIE).lower()

def test_expired_token_lifetime_aborts_login(env):
    cookie, state, nonce = start_flow(env)
    set_tokens(env, nonce, access={"exp": NOW + 10})
    env.clock.advance(10.0)
    response = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert len(env.exchange_calls) == 1
    assert response.status_code == 400
    assert not env.sessions._sessions

def test_session_cookie_attributes(env):
    _, _, response = succeed(env)
    directive = cookie_directive(response, SESSION_COOKIE).lower()
    assert "httponly" in directive
    assert "samesite=strict" in directive
    assert "path=/" in directive
    assert "max-age=300" in directive
    assert "domain" not in directive
    assert "secure" not in directive

def test_secure_session_cookie(monkeypatch, key):
    secure_env = make_env(monkeypatch, key, secure_cookies=True)
    _, _, response = succeed(secure_env)
    assert "secure" in cookie_directive(response, SESSION_COOKIE).lower()

def test_ui_receives_only_the_csrf_token(env):
    _, _, response = succeed(env)
    assert len(env.rendered) == 1
    csrf = env.rendered[0]
    assert csrf in response.text
    for secret in (env.endpoint["body"]["access_token"], env.endpoint["body"]["id_token"],
                   SECRET, CODE, REG_TOKEN):
        assert secret not in response.text
    assert response.headers["cache-control"] == "no-store"

@pytest.mark.parametrize("outcome", ["raises", "empty"])
def test_rendering_failure_invalidates_the_session(monkeypatch, key, outcome):
    def broken(csrf):
        if outcome == "empty":
            return ""
        raise RuntimeError("render defect")

    broken_env = make_env(monkeypatch, key, render=broken)
    _, _, response = succeed(broken_env)
    assert response.status_code == 500
    assert "render defect" not in response.text
    assert cookie_directive(response, SESSION_COOKIE) is None
    assert "max-age=0" in cookie_directive(response, LOGIN_COOKIE).lower()
    assert broken_env.sessions._sessions == {}

@pytest.mark.parametrize("status", [400, 403, 503])
def test_error_responses_are_generic_html(env, status):
    if status == 400:
        response = do_login(env, origin="http://evil.example")
    elif status == 403:
        response = do_login(env, token="wrong")
    else:
        login_response, cookie = begin(env)
        state = state_of(login_response)
        env.endpoint["error"] = httpx.ConnectError("unavailable")
        response = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert response.status_code == status
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert SECRET not in response.text

# AUTHENTICATION EVENTS
def test_event_fields_are_well_formed(env, capsys):
    do_login(env, origin="http://evil.example")
    record = events(capsys)[0]
    assert set(record) == {"ts", "request_id", "event", "reason", "detail"}
    assert re.fullmatch(r"[0-9a-f]{32}", record["request_id"])
    assert re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z", record["ts"]
    )
    assert record["event"] == "login_csrf_failed"
    assert record["reason"] == "csrf validation failed"

def test_verified_username_is_recorded_only_after_verification(env, capsys):
    _, _, response = succeed(env, access={"device_trusted": False})
    record = events(capsys)[0]
    assert record["username"] == "alice"
    assert record["detail"] == "device_not_trusted"

def test_unverified_username_is_never_recorded(env, capsys):
    do_login(env, token="wrong")
    assert "username" not in events(capsys)[0]

def test_events_never_leak_credentials(env, capsys):
    cookie, state, _ = start_flow(env)
    set_tokens(env, "mismatched-nonce")
    assert do_callback(env, f"code={CODE}&state={state}", cookie).status_code == 400
    rendered = capsys.readouterr().err
    for secret in (SECRET, REG_TOKEN, CODE, cookie, state,
                   env.endpoint["body"]["access_token"]):
        assert secret not in rendered

def test_logging_failure_preserves_the_rejection(env, monkeypatch):
    from app.auth import events as event_module

    def broken(text):
        raise OSError("stderr unavailable")

    monkeypatch.setattr(event_module, "sys", SimpleNamespace(stderr=SimpleNamespace(write=broken)))
    assert do_login(env, origin="http://evil.example").status_code == 400

def test_events_helper_never_raises(monkeypatch):
    class Broken:
        def write(self, text):
            raise OSError("closed")

        def flush(self):
            raise OSError("closed")

    from app.auth import events as event_module
    monkeypatch.setattr(event_module, "sys", SimpleNamespace(stderr=Broken()))
    assert log_auth_event(
        request_id="a" * 32, event="logout_csrf_failed",
        reason="csrf validation failed", detail="csrf_mismatch",
    ) is None

def test_no_audit_gate_or_database_call(env, monkeypatch):
    import app.api.audit_gate as gate

    def forbidden(*args, **kwargs):
        raise AssertionError("login must not write chained audit records")

    monkeypatch.setattr(gate, "write_audit", forbidden)
    monkeypatch.setattr(gate, "record_terminal_audit", forbidden)
    _, _, response = succeed(env)
    assert response.status_code == 200

# PUBLIC INTERFACE
def test_previous_exports_remain_available():
    import app.auth as auth
    expected = [
        "DeviceEntry", "DeviceRegistry", "DeviceRegistryError",
        "is_registered_device", "parse_device_registry",
        "PKCE_METHOD", "generate_code_challenge", "generate_code_verifier",
        "LOGIN_TRANSACTION_TTL_SECONDS", "LoginStart", "LoginTransaction",
        "LoginTransactionError", "LoginTransactionStore",
        "SESSION_MAX_AGE_SECONDS", "BrowserSession", "SessionStart",
        "SessionError", "CSRFError", "SessionStore", "requires_csrf", "validate_csrf",
        "OIDCError", "TokenPair", "exchange_authorization_code", "verify_id_token",
    ]
    assert len(expected) == 25
    for name in expected + ["create_login_router", "log_auth_event"]:
        assert name in auth.__all__
        assert hasattr(auth, name)

def test_registration_module_still_works(env):
    assert is_registered_device(
        env.registry, device_id=DEVICE_ID, registration_token=REG_TOKEN
    ) is True

def test_import_reads_no_environment(monkeypatch):
    import os

    def forbidden(*args, **kwargs):
        raise AssertionError("environment access at import")

    monkeypatch.setattr(os, "getenv", forbidden)
    import importlib.util
    spec = importlib.util.spec_from_file_location("app.auth._login_check", login_module.__file__)
    spec.loader.exec_module(importlib.util.module_from_spec(spec))

@pytest.mark.parametrize("body", [
    b"device_id=lab-host-01&registration_token=%FF",
    b"device_id=lab-host-01&registration_token=%ZZ",
])
def test_invalid_percent_encoding_is_refused(env, body):
    response = do_login(env, body=body)
    assert response.status_code == 403
    assert not env.transactions._pending

def test_success_clears_correlation_cookie(env):
    _, _, response = succeed(env)
    assert response.status_code == 200
    assert "max-age=0" in cookie_directive(response, LOGIN_COOKIE).lower()

def test_auth_event_rejects_unrecognised_detail(capsys):
    log_auth_event(request_id="a" * 32, event="callback_rejected",
                   reason="login transaction invalid", detail="secret_value")
    assert events(capsys)[0]["detail"] == "invalid"

def test_unexpected_callback_failure_clears_cookie(env, monkeypatch):
    cookie, state, _ = start_flow(env)

    async def broken(*args, **kwargs):
        raise RuntimeError("sensitive upstream defect")

    monkeypatch.setattr(login_module, "exchange_authorization_code", broken)
    response = do_callback(env, f"code={CODE}&state={state}", cookie)
    assert response.status_code == 500
    assert "sensitive upstream defect" not in response.text
    assert "max-age=0" in cookie_directive(response, LOGIN_COOKIE).lower()
    assert not env.transactions._pending and not env.sessions._sessions
