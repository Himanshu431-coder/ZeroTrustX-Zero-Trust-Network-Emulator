"""Gateway integration through ASGI with simulated network and database I/O."""

import asyncio
import gzip
import hashlib
import json
import re
import secrets
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError
from starlette.requests import Request

from app.api import context, enforcement, main, protected
from app.audit.errors import CONFIRMED_ROLLBACK, INDETERMINATE, AuditWriteError
from app.audit.validation import validate_record
from app.auth import SessionStore, LoginTransactionStore, SessionError, oidc
from app.auth.pkce import generate_code_challenge
from app.security import tokens as security_tokens

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


BASE = "http://localhost:8000"
ISSUER = "http://localhost:8080/realms/ztx"
PUBLIC_AUTH_URL = ISSUER + "/protocol/openid-connect/auth"
TOKEN_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token"
INTROSPECT = TOKEN_URL + "/introspect"
OPA_URL = "http://opa:8181/v1/data/ztx/authz/decision"
UPSTREAM_A = "http://service-a:8000"
UPSTREAM_B = "http://service-b:8000"
CALLBACK_URI = BASE + "/auth/callback"
LOGOUT_URL = ISSUER + "/protocol/openid-connect/logout?client_id=ztx-lab-device"

LAB_CLIENT = "ztx-lab-device"
PEP_CLIENT = "ztx-pep"
LAB_SECRET = "synthetic-lab-secret"
PEP_SECRET = "synthetic-pep-secret"
DB_PASSWORD = "synthetic-db-password"
DEVICE_ID = "lab-host-01"
REG_TOKEN = "synthetic-registration-token"
KID = "pep6-key"
NOW = 1_800_000_000
MONO = 1000.0
SESSION_COOKIE = "ztx_session"
LOGIN_COOKIE = "ztx_login"
DROP = object()

GRANTED = "granted by role permission"
UNTRUSTED = "untrusted device"
WINDOW = "outside access window"
DEFAULT_DENY = "no rule grants this action (deny by default)"
ENGINE_DOWN = "policy engine unavailable"
EVAL_ERROR = "policy evaluation error"
UNKNOWN_MAPPING = "unknown resource or method"
AUDIT_DOWN = "audit storage unavailable"
CONNECTION_ERROR = "upstream connection error"
UPSTREAM_TIMEOUT = "upstream timeout"
MISSING_TOKEN = "missing token"
INVALID_TOKEN = "invalid token"
CSRF_FAILED = "csrf validation failed"

ALLOW_BODY = {"result": {"allow": True, "reason": GRANTED}}
REQUEST_ID_SHAPE = re.compile(r"[0-9a-f]{32}")
CSRF_META = re.compile(r'<meta name="ztx-csrf-token" content="([^"]+)">')

VALID_ENV = {
    "KEYCLOAK_ISSUER": ISSUER,
    "KEYCLOAK_INTERNAL_URL": "http://keycloak:8080",
    "KEYCLOAK_REALM": "ztx",
    "PEP_CLIENT_ID": PEP_CLIENT,
    "PEP_CLIENT_SECRET": PEP_SECRET,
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
    "PEP_DB_PASSWORD": DB_PASSWORD,
    "TZ": "Asia/Kolkata",
}

PROTECTED = [("/{service}", None), ("/{service}/{path:path}", None)]
CONSTRUCTION_SURFACE = [("/healthz", {"GET"}), *PROTECTED]
RUNNING_SURFACE = [
    ("/healthz", {"GET"}),
    ("/auth/login", {"POST"}),
    ("/auth/callback", {"GET"}),
    ("/auth/logout", {"POST"}),
    *PROTECTED,
]
NINE_FIELDS = {
    "ts", "request_id", "username", "resource", "action",
    "verdict", "stage", "reason", "latency_ms",
}


class Clock:
    """Deterministic clock injected into stores and time-reading modules."""

    def __init__(self, now):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Boundary:
    """One in-memory dispatcher for every outbound HTTP boundary."""

    def __init__(self, key, wall, mono):
        self.key = key
        self.wall = wall
        self.mono = mono
        self.active = True
        self.introspect_status = 200
        self.introspect_body = None
        self.introspect_raw = None
        self.decision = ALLOW_BODY
        self.decision_fn = None
        self.opa_status = 200
        self.opa_raw = None
        self.upstream_status = 200
        self.upstream_body = b"upstream-body"
        self.upstream_headers = [(b"content-type", b"text/plain")]
        self.errors = {}
        self.codes = {}
        self.issued = {}
        self.introspections = []
        self.opa_requests = []
        self.upstream_requests = []
        self.token_requests = []

    def sign(self, **claims):
        now = int(self.wall.now)
        payload = {"iss": ISSUER, "sub": "alice-id", "iat": now, "exp": now + 300}
        payload.update(claims)
        payload = {k: v for k, v in payload.items() if v is not DROP}
        return jwt.encode(payload, self.key, algorithm="RS256", headers={"kid": KID})

    def access_token(self, **overrides):
        claims = {
            "aud": PEP_CLIENT, "preferred_username": "alice", "device_trusted": True,
            "realm_access": {"roles": ["service_a_user"]},
        }
        claims.update(overrides)
        return self.sign(**claims)

    def arm(self, redirect):
        params = parse_qs(urlsplit(redirect.headers["location"]).query)
        code = "code-" + secrets.token_urlsafe(9)
        self.codes[code] = (params["code_challenge"][0], params["nonce"][0])
        return params["state"][0], code

    async def handle(self, request):
        await request.aread()
        url = str(request.url)

        if url in (INTROSPECT, OPA_URL):
            self.mono.advance(0.1)
            calls = self.introspections if url == INTROSPECT else self.opa_requests
            calls.append(request)
            if url in self.errors:
                raise self.errors[url]
            if url == INTROSPECT:
                status, raw, body = self.introspect_status, self.introspect_raw, self.introspect_body
                if body is None:
                    body = {"active": self.active}
            else:
                status, raw, body = self.opa_status, self.opa_raw, self.decision
                if self.decision_fn is not None:
                    body = self.decision_fn(json.loads(request.content)["input"])
            if raw is not None:
                return httpx.Response(status, content=raw)
            return httpx.Response(status, json=body)

        if url == TOKEN_URL:
            self.token_requests.append(request)
            if url in self.errors:
                raise self.errors[url]
            form = parse_qs(request.content.decode())
            assert form["grant_type"] == ["authorization_code"]
            assert form["redirect_uri"] == [CALLBACK_URI]
            challenge, nonce = self.codes.pop(form["code"][0])
            assert generate_code_challenge(form["code_verifier"][0]) == challenge
            self.issued = {
                "access_token": self.access_token(),
                "id_token": self.sign(aud=LAB_CLIENT, azp=LAB_CLIENT, nonce=nonce),
            }
            return httpx.Response(200, json={**self.issued, "expires_in": 300})

        for base in (UPSTREAM_A, UPSTREAM_B):
            if url == base or url.startswith(base + "/"):
                self.mono.advance(0.5)
                self.upstream_requests.append(request)
                if base in self.errors:
                    raise self.errors[base]
                return httpx.Response(
                    self.upstream_status,
                    stream=httpx.ByteStream(self.upstream_body),
                    headers=self.upstream_headers,
                )

        raise AssertionError(f"unexpected outbound request: {url}")


class Writer:
    """Database-writer stand-in. Validates every record with the real validator."""

    def __init__(self, mono):
        self.mono = mono
        self.records = []
        self.error = None

    def __call__(self, record_fields):
        self.records.append(dict(record_fields))
        validate_record(record_fields)
        self.mono.advance(5.0)
        if self.error is not None:
            raise self.error
        return len(self.records)


def deny_body(reason):
    return {"result": {"allow": False, "reason": reason}}


def surface(app):
    return [(route.path, route.methods) for route in app.routes]


@asynccontextmanager
async def running(app):
    async with app.router.lifespan_context(app), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=BASE
    ) as client:
        yield client


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def gateway(monkeypatch, signing_key):
    for name, value in VALID_ENV.items():
        monkeypatch.setenv(name, value)

    wall, mono = Clock(NOW), Clock(MONO)
    for module in (security_tokens, oidc):
        monkeypatch.setattr(module, "time", SimpleNamespace(time=wall, monotonic=time.monotonic))
    for module in (enforcement, context):
        monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=mono))
    monkeypatch.setattr(main, "SessionStore", lambda: SessionStore(clock=wall))
    monkeypatch.setattr(main, "LoginTransactionStore", lambda: LoginTransactionStore(clock=mono))

    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
    entry.update({"kid": KID, "alg": "RS256", "use": "sig"})
    jwks = {"mode": "ok"}

    def fake_fetch(self):
        if jwks["mode"] == "down":
            raise PyJWKClientConnectionError("jwks unreachable")
        self._last_successful_fetch = time.monotonic()
        if jwks["mode"] == "empty":
            return {"keys": []}
        return {"keys": [entry]}

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)

    boundary = Boundary(signing_key, wall, mono)
    monkeypatch.setattr(
        httpx.AsyncHTTPTransport, "handle_async_request", boundary.handle
    )

    pool = Mock()
    monkeypatch.setattr(main, "open_pool", pool.open)
    monkeypatch.setattr(main, "close_pool", pool.close)

    writer = Writer(mono)
    monkeypatch.setattr("app.api.audit_gate.write_audit", writer)

    return SimpleNamespace(
        app=main.create_app(), http=boundary, writer=writer, pool=pool,
        wall=wall, mono=mono, jwks=jwks,
    )


@pytest.fixture
async def client(gateway):
    async with running(gateway.app) as browser:
        yield browser


@pytest.fixture
def body_spy(monkeypatch):
    calls = []
    real = Request.body

    async def spy(self):
        calls.append(self)
        return await real(self)

    monkeypatch.setattr(Request, "body", spy)
    return calls


def bearer(gateway, **overrides):
    return {"Authorization": "Bearer " + gateway.http.access_token(**overrides)}


async def get_records(gateway, client, **claims):
    return await client.get("/a/records", headers=bearer(gateway, **claims))


async def login(client, *, origin=BASE, device_id=DEVICE_ID, token=REG_TOKEN):
    return await client.post(
        "/auth/login",
        data={"device_id": device_id, "registration_token": token},
        headers={"Origin": origin},
    )


async def sign_in(gateway, client):
    start = await login(client)
    assert start.status_code == 303
    state, code = gateway.http.arm(start)
    callback = await client.get("/auth/callback", params={"code": code, "state": state})
    assert callback.status_code == 200
    exchange = gateway.http.token_requests[-1]
    verifier = parse_qs(exchange.content.decode())["code_verifier"][0]
    visible = callback.text + str(callback.headers) + str(start.headers)
    assert_no_secrets(visible, *gateway.http.issued.values(), verifier, REG_TOKEN, LAB_SECRET)
    return start, callback


def csrf_of(callback):
    # The signed-in page must expose the CSRF token once, in its meta element.
    [csrf] = CSRF_META.findall(callback.text)
    assert callback.text.count(csrf) == 1
    return csrf


def record_of(gateway):
    [record] = gateway.writer.records
    assert set(record) == NINE_FIELDS
    return record


def records_by_id(gateway):
    return {r["request_id"]: r for r in gateway.writer.records}


def upstream_of(gateway):
    [request] = gateway.http.upstream_requests
    return request


def opa_input(gateway, index=0):
    return json.loads(gateway.http.opa_requests[index].content)["input"]


def log_lines(capsys):
    return [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.strip()]


def assert_event(lines, event, **fields):
    [entry] = events_of(lines, event)
    datetime.strptime(entry["ts"], "%Y-%m-%dT%H:%M:%S.%fZ")
    assert entry == {"ts": entry["ts"], "event": event, **fields}


def events_of(lines, event):
    return [line for line in lines if line.get("event") == event]


def header_values(message, name):
    return [v for k, v in message.headers.raw if k.lower() == name.lower().encode()]


def assert_denied(response, status, reason):
    assert response.status_code == status
    body = response.json()
    request_id = response.headers["x-request-id"]
    assert REQUEST_ID_SHAPE.fullmatch(request_id)
    assert body == {"verdict": "DENY", "reason": reason, "request_id": request_id}
    return request_id


def assert_no_secrets(text, *secrets):
    for secret in secrets:
        assert secret not in text

# A. complete successful Bearer flows
@pytest.mark.parametrize(
    "method,path,service,action,base",
    [
        ("GET", "/a/records", "service-a", "read", UPSTREAM_A),
        ("HEAD", "/a/records", "service-a", "read", UPSTREAM_A),
        ("POST", "/a/records", "service-a", "write", UPSTREAM_A),
        ("PUT", "/b/items/123", "service-b", "write", UPSTREAM_B),
        ("PATCH", "/b/items/123", "service-b", "write", UPSTREAM_B),
        ("DELETE", "/b/items/123", "service-b", "write", UPSTREAM_B),
    ],
)
async def test_bearer_flow_reaches_the_correct_upstream(
    gateway, client, method, path, service, action, base
):
    query = "expand=all&tag=one&tag=two"
    content = b"" if method in ("GET", "HEAD") else b'{"n":1}'
    if method == "HEAD":
        gateway.http.upstream_body = b""

    response = await client.request(
        method, f"{path}?{query}", headers=bearer(gateway), content=content
    )

    assert response.status_code == 200
    assert response.content == gateway.http.upstream_body
    assert len(gateway.http.introspections) == 1
    assert len(gateway.http.opa_requests) == 1

    payload = opa_input(gateway)
    assert payload["subject"] == {"user": "alice", "roles": ["service_a_user"]}
    assert (payload["resource"], payload["action"]) == (service, action)
    assert payload["context"]["device_trusted"] is True
    assert type(payload["context"]["hour"]) is int
    assert 0 <= payload["context"]["hour"] < 24

    request = upstream_of(gateway)
    assert str(request.url) == f"{base}/{path.split('/', 2)[2]}?{query}"
    assert request.method == method
    assert request.content == content
    assert request.url.query == query.encode()

    record = record_of(gateway)
    assert (record["verdict"], record["stage"], record["reason"]) == ("ALLOW", "policy", GRANTED)
    assert (record["resource"], record["action"]) == (service, action)
    assert record["username"] == "alice"
    assert response.headers["x-request-id"] == record["request_id"]

async def test_latency_excludes_the_audit_write_and_forwarding(gateway, client):
    response = await get_records(gateway, client)
    assert response.status_code == 200
    assert record_of(gateway)["latency_ms"] == 200
    assert gateway.mono.now == pytest.approx(MONO + 0.1 + 0.1 + 5.0 + 0.5)

# B. complete browser BFF lifecycle
async def test_complete_bff_lifecycle(gateway, client, capsys):
    start, callback = await sign_in(gateway, client)

    location = start.headers["location"]
    assert location.partition("?")[0] == PUBLIC_AUTH_URL
    assert "keycloak:8080" not in location
    params = parse_qs(urlsplit(location).query)
    assert params["client_id"] == [LAB_CLIENT]
    assert params["redirect_uri"] == [CALLBACK_URI]
    assert params["code_challenge_method"] == ["S256"]
    assert len(params["state"][0]) == 43
    assert len(params["nonce"][0]) == 43

    session_id = client.cookies.get(SESSION_COOKIE)
    assert session_id
    assert LOGIN_COOKIE in start.cookies
    assert client.cookies.get(LOGIN_COOKIE) is None
    csrf = csrf_of(callback)
    runtime = gateway.app.state.runtime
    assert runtime.sessions.resolve(session_id).csrf_token == csrf
    assert len(gateway.http.token_requests) == 1
    assert not gateway.writer.records

    read = await client.get("/a/records")
    assert read.status_code == 200
    assert upstream_of(gateway).url.path == "/records"

    write = await client.post(
        "/b/items", content=b"browser-body", headers={"X-CSRF-Token": csrf}
    )
    assert write.status_code == 200
    assert len(gateway.writer.records) == 2
    assert {r["username"] for r in gateway.writer.records} == {"alice"}

    out = await client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert out.status_code == 204 and out.content == b""
    assert client.cookies.get(SESSION_COOKIE) is None
    with pytest.raises(SessionError):
        runtime.sessions.resolve(session_id)

    after = await client.get("/a/records")
    assert_denied(after, 401, MISSING_TOKEN)
    assert len(gateway.writer.records) == 3

    assert gateway.app.state.keycloak_logout_url == LOGOUT_URL
    assert_no_secrets(
        callback.text.replace(csrf, "", 1) + out.text + str(out.headers) + location,
        *gateway.http.issued.values(), LAB_SECRET, REG_TOKEN, session_id, csrf,
    )
    capsys.readouterr()

async def test_logout_url_is_generated_not_executed(gateway, client):
    await sign_in(gateway, client)
    url = gateway.app.state.keycloak_logout_url
    parts = urlsplit(url)
    assert parts.netloc == "localhost:8080"
    assert parts.path == "/realms/ztx/protocol/openid-connect/logout"
    assert parse_qs(parts.query) == {"client_id": [LAB_CLIENT]}
    assert "id_token_hint" not in url
    session_id = client.cookies.get(SESSION_COOKIE)
    csrf = gateway.app.state.runtime.sessions.resolve(session_id).csrf_token
    assert (await client.post("/auth/logout", headers={"X-CSRF-Token": csrf})).status_code == 204
    assert len(gateway.http.token_requests) == 1
    assert not gateway.http.introspections

async def test_authentication_endpoints_write_no_chained_rows(gateway, client, capsys):
    refused = await login(client, token="wrong-token")
    assert refused.status_code == 403
    await sign_in(gateway, client)
    bad = await client.post("/auth/logout", headers={"X-CSRF-Token": "wrong"})
    assert bad.status_code == 400
    assert not gateway.writer.records
    lines = log_lines(capsys)
    assert [line["event"] for line in lines] == ["login_refused", "logout_csrf_failed"]
    assert events_of(lines, "audit_write_failed") == []

# C. authentication and credential failures
AUTH_FAILURES = [
    pytest.param("missing", 401, "token", MISSING_TOKEN, None, 0, id="missing"),
    pytest.param("malformed", 401, "token", MISSING_TOKEN, None, 0, id="malformed"),
    pytest.param("duplicate", 401, "token", MISSING_TOKEN, None, 0, id="duplicate-auth"),
    pytest.param("scheme", 401, "token", MISSING_TOKEN, None, 0, id="unsupported-scheme"),
    pytest.param("bad-signature", 401, "token", INVALID_TOKEN, None, 0, id="bad-signature"),
    pytest.param("expired", 401, "token", "token expired", None, 0, id="expired"),
    pytest.param("issuer", 401, "token", INVALID_TOKEN, None, 0, id="wrong-issuer"),
    pytest.param("audience", 401, "token", INVALID_TOKEN, None, 0, id="wrong-audience"),
    pytest.param("claims", 401, "token", INVALID_TOKEN, None, 0, id="missing-claim"),
    pytest.param("roles", 401, "token", INVALID_TOKEN, "alice", 1, id="malformed-roles"),
    pytest.param("inactive", 401, "revocation", "session not active", "alice", 1, id="inactive"),
]

@pytest.mark.parametrize("mode,status,stage,reason,username,introspections", AUTH_FAILURES)
async def test_authentication_failures_are_audited_once(
    gateway, client, mode, status, stage, reason, username, introspections
):
    overrides = {
        "expired": {"exp": NOW - 3600},
        "issuer": {"iss": "http://evil.example/realms/ztx"},
        "audience": {"aud": "account"},
        "claims": {"preferred_username": DROP},
        "roles": {"realm_access": {"roles": [1]}},
    }
    if mode == "missing":
        headers = {}
    elif mode == "malformed":
        headers = {"Authorization": "Bearer abc,def"}
    elif mode == "duplicate":
        headers = list(bearer(gateway).items()) * 2
    elif mode == "scheme":
        headers = {"Authorization": "Basic dXNlcjpwYXNz"}
    elif mode == "bad-signature":
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        issuer = Boundary(other, gateway.wall, gateway.mono)
        headers = {"Authorization": "Bearer " + issuer.access_token(preferred_username="mallory")}
    else:
        gateway.http.active = mode != "inactive"
        headers = bearer(gateway, **overrides.get(mode, {}))

    response = await client.get("/a/records", headers=headers)
    request_id = assert_denied(response, status, reason)

    record = record_of(gateway)
    assert (record["stage"], record["reason"], record["verdict"]) == (stage, reason, "DENY")
    assert record["username"] == username
    assert record["request_id"] == request_id
    expected = ("service-a", "read") if mode == "roles" else (None, None)
    assert (record["resource"], record["action"]) == expected
    assert len(gateway.http.introspections) == introspections
    assert gateway.http.opa_requests == []
    assert not gateway.http.upstream_requests

async def test_malformed_bearer_never_resolves_a_valid_session(gateway, client):
    runtime = gateway.app.state.runtime
    session = runtime.sessions.create(
        access_token=gateway.http.access_token(), expires_at=gateway.wall.now + 300
    )
    response = await client.get(
        "/a/records",
        headers=[("Authorization", "Bearer abc,def"),
                 ("Cookie", f"{SESSION_COOKIE}={session.session_id}")],
    )
    assert_denied(response, 401, MISSING_TOKEN)
    assert not gateway.http.introspections
    assert runtime.sessions.resolve(session.session_id).csrf_token == session.csrf_token

async def test_valid_bearer_takes_precedence_over_a_session_cookie(gateway, client):
    runtime = gateway.app.state.runtime
    bob = gateway.http.access_token(sub="bob-id", preferred_username="bob")
    session = runtime.sessions.create(access_token=bob, expires_at=gateway.wall.now + 300)
    response = await client.post(
        "/a/records",
        headers=[("Authorization", "Bearer " + gateway.http.access_token()),
                 ("Cookie", f"{SESSION_COOKIE}={session.session_id}")],
        content=b"bearer-wins",
    )
    assert response.status_code == 200
    assert opa_input(gateway)["subject"]["user"] == "alice"
    assert record_of(gateway)["username"] == "alice"

@pytest.mark.parametrize("supplied", ["missing", "invalid", "duplicate"])
async def test_cookie_csrf_failures_preserve_the_session(gateway, client, supplied):
    _, callback = await sign_in(gateway, client)
    session_id = client.cookies.get(SESSION_COOKIE)
    csrf = csrf_of(callback)
    headers = {}
    if supplied == "invalid":
        headers = {"X-CSRF-Token": "wrong-token"}
    elif supplied == "duplicate":
        headers = [("X-CSRF-Token", csrf), ("X-CSRF-Token", csrf)]

    response = await client.post("/a/records", headers=headers, content=b"payload")
    assert_denied(response, 400, CSRF_FAILED)
    record = record_of(gateway)
    assert (record["stage"], record["reason"]) == ("token", CSRF_FAILED)
    assert not gateway.http.introspections
    assert not gateway.http.upstream_requests
    assert gateway.app.state.runtime.sessions.resolve(session_id).csrf_token == csrf

@pytest.mark.parametrize("mode", ["unknown", "duplicate", "expired"])
async def test_unusable_session_identifiers_are_missing_token(gateway, client, mode):
    await sign_in(gateway, client)
    session_id = client.cookies.get(SESSION_COOKIE)
    headers = {}
    if mode == "unknown":
        headers = {"Cookie": f"{SESSION_COOKIE}=unknown-session"}
    elif mode == "duplicate":
        headers = [("Cookie", f"{SESSION_COOKIE}={session_id}"),
                   ("Cookie", f"{SESSION_COOKIE}={session_id}")]
    else:
        gateway.wall.advance(300.0)

    response = await client.get("/a/records", headers=headers)
    assert_denied(response, 401, MISSING_TOKEN)
    assert not gateway.http.introspections
    assert not gateway.http.upstream_requests

# D. Keycloak and JWKS availability
@pytest.mark.parametrize(
    "mode,status,reason,username",
    [
        ("timeout", 503, "identity service unavailable", "alice"),
        ("refused", 503, "identity service unavailable", "alice"),
        ("status", 503, "identity service unavailable", "alice"),
        ("malformed", 503, "identity service unavailable", "alice"),
        ("no-active", 503, "identity service unavailable", "alice"),
        ("non-boolean", 503, "identity service unavailable", "alice"),
        ("inactive", 401, "session not active", "alice"),
    ],
)
async def test_introspection_outcomes(gateway, client, mode, status, reason, username):
    boundary = gateway.http
    if mode == "timeout":
        boundary.errors[INTROSPECT] = httpx.ReadTimeout("slow")
    elif mode == "refused":
        boundary.errors[INTROSPECT] = httpx.ConnectError("refused")
    elif mode == "status":
        boundary.introspect_status = 503
    elif mode == "malformed":
        boundary.introspect_raw = b"{not json"
    elif mode == "no-active":
        boundary.introspect_body = {"username": "alice"}
    elif mode == "non-boolean":
        boundary.introspect_body = {"active": "true"}
    else:
        boundary.active = False

    response = await get_records(gateway, client)
    assert_denied(response, status, reason)
    record = record_of(gateway)
    assert record["username"] == username
    assert record["stage"] == ("revocation" if status == 401 else "unavailable")
    assert len(boundary.introspections) == 1
    assert boundary.opa_requests == []
    assert boundary.upstream_requests == []

@pytest.mark.parametrize("mode", ["down", "empty"])
async def test_jwks_failures_are_unavailable_without_a_username(gateway, client, mode):
    gateway.jwks["mode"] = mode
    response = await get_records(gateway, client)
    assert_denied(response, 503, "identity service unavailable")
    record = record_of(gateway)
    assert record["username"] is None
    assert record["stage"] == "unavailable"
    assert not gateway.http.introspections
    assert not gateway.http.upstream_requests

async def test_active_true_is_the_only_accepted_value(gateway, client):
    gateway.http.introspect_body = {"active": True, "preferred_username": "other"}
    response = await get_records(gateway, client)
    assert response.status_code == 200
    assert opa_input(gateway)["subject"]["user"] == "alice"

# E. mapping and trusted context
@pytest.mark.parametrize(
    "method,path,resource,action",
    [
        ("GET", "/x/records", None, "read"),
        ("TRACE", "/a/records", "service-a", None),
        ("OPTIONS", "/a/records", "service-a", None),
        ("CONNECT", "/x/records", None, None),
        ("PROPFIND", "/b/items", "service-b", None),
    ],
)
async def test_unknown_mapping_is_audited_before_policy(
    gateway, client, method, path, resource, action
):
    response = await client.request(method, path, headers=bearer(gateway))
    assert_denied(response, 403, UNKNOWN_MAPPING)
    record = record_of(gateway)
    assert (record["resource"], record["action"]) == (resource, action)
    assert (record["stage"], record["username"]) == ("policy", "alice")
    assert gateway.http.opa_requests == []
    assert not gateway.http.upstream_requests

async def test_client_supplied_context_never_reaches_opa(gateway, client):
    headers = {
        **bearer(gateway),
        "X-User": "mallory",
        "X-Roles": "admin",
        "X-Device-Trusted": "true",
        "X-Forwarded-User": "mallory",
        "X-Hour": "3",
    }
    response = await client.get("/a/records?hour=3&user=mallory", headers=headers)
    assert response.status_code == 200
    payload = opa_input(gateway)
    assert payload["subject"] == {"user": "alice", "roles": ["service_a_user"]}
    assert "mallory" not in gateway.http.opa_requests[0].content.decode()
    assert set(payload["context"]) == {"device_trusted", "hour"}

@pytest.mark.parametrize("value", ["true", 1, None, DROP])
async def test_device_trust_requires_the_exact_boolean(gateway, client, value):
    gateway.http.decision = deny_body(UNTRUSTED)
    response = await client.get("/a/records", headers=bearer(gateway, device_trusted=value))
    assert_denied(response, 403, UNTRUSTED)
    assert opa_input(gateway)["context"]["device_trusted"] is False
    assert record_of(gateway)["stage"] == "context"

async def test_hour_comes_from_the_pep_clock(gateway, client, monkeypatch):
    # 04:30 UTC is 10:00 in Asia/Kolkata.
    instant = datetime(2026, 12, 28, 4, 30, tzinfo=timezone.utc)
    hour = Mock(side_effect=lambda: context.current_hour(instant))
    monkeypatch.setattr(enforcement, "current_hour", hour)
    response = await client.get("/a/records", headers={**bearer(gateway), "X-Hour": "23"})
    assert response.status_code == 200
    hour.assert_called_once_with()
    assert opa_input(gateway)["context"]["hour"] == 10

# F. Policy decisions and OPA failures
@pytest.mark.parametrize(
    "reason,stage", [(UNTRUSTED, "context"), (WINDOW, "context"), (DEFAULT_DENY, "policy")]
)
async def test_policy_denials_are_audited(gateway, client, reason, stage):
    gateway.http.decision = deny_body(reason)
    response = await get_records(gateway, client)
    assert_denied(response, 403, reason)
    record = record_of(gateway)
    assert (record["verdict"], record["stage"], record["reason"]) == ("DENY", stage, reason)
    assert len(gateway.http.opa_requests) == 1
    assert not gateway.http.upstream_requests


async def assert_policy_error(gateway, client, reason):
    request_id = assert_denied(await get_records(gateway, client), 503, reason)
    record = record_of(gateway)
    assert record["request_id"] == request_id
    assert (record["verdict"], record["stage"], record["reason"]) == ("DENY", "unavailable", reason)
    assert len(gateway.http.opa_requests) == 1
    assert not gateway.http.upstream_requests

@pytest.mark.parametrize("status", [408, 502, 503, 504])
async def test_availability_statuses_are_engine_unavailable(gateway, client, status):
    gateway.http.opa_status = status
    gateway.http.decision = {**ALLOW_BODY, "errors": [{"code": "x"}]}
    await assert_policy_error(gateway, client, ENGINE_DOWN)

@pytest.mark.parametrize("status", [301, 400, 404, 429, 500])
async def test_other_statuses_are_evaluation_errors(gateway, client, status):
    gateway.http.opa_status = status
    await assert_policy_error(gateway, client, EVAL_ERROR)

@pytest.mark.parametrize(
    "error", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow"), httpx.ConnectTimeout("slow")]
)
async def test_opa_transport_failures(gateway, client, error):
    gateway.http.errors[OPA_URL] = error
    await assert_policy_error(gateway, client, ENGINE_DOWN)


INVALID_DECISIONS = [
    pytest.param({"opa_raw": b"{not json"}, id="malformed-json"),
    pytest.param({"opa_raw": b""}, id="empty-body"),
    pytest.param({"opa_raw": b"null"}, id="top-level-null"),
    pytest.param({"decision": {}}, id="missing-result"),
    pytest.param({"decision": {"result": None}}, id="null-result"),
    pytest.param({"decision": {"result": {"reason": GRANTED}}}, id="missing-allow"),
    pytest.param({"decision": {"result": {"allow": 1, "reason": GRANTED}}}, id="numeric-allow"),
    pytest.param({"decision": {"result": {"allow": "true", "reason": GRANTED}}}, id="string-allow"),
    pytest.param({"decision": {"result": {"allow": True, "reason": "because"}}}, id="unknown-reason"),
    pytest.param({"decision": {"result": {"allow": True, "reason": UNTRUSTED}}}, id="contradictory"),
    pytest.param({"decision": {**ALLOW_BODY, "errors": [{"code": "x"}]}}, id="errors-array"),
    pytest.param({"decision": {**ALLOW_BODY, "errors": "malformed"}}, id="errors-non-array"),
]

@pytest.mark.parametrize("case", INVALID_DECISIONS)
async def test_invalid_decisions_fail_closed(gateway, client, case):
    for name, value in case.items():
        setattr(gateway.http, name, value)
    await assert_policy_error(gateway, client, EVAL_ERROR)

async def test_policy_is_evaluated_for_every_request(gateway, client):
    for _ in range(3):
        assert (await get_records(gateway, client)).status_code == 200
    assert len(gateway.http.opa_requests) == 3
    assert len(gateway.http.introspections) == 3
    assert len(gateway.writer.records) == len(records_by_id(gateway)) == 3

# G. audit-before-forward enforcement
async def test_forwarding_and_body_read_wait_for_audit_confirmation(
    gateway, client, monkeypatch, body_spy
):
    started, release = asyncio.Event(), asyncio.Event()
    real = enforcement.record_terminal_audit

    async def pending(record):
        started.set()
        await release.wait()
        return await real(record)

    monkeypatch.setattr(enforcement, "record_terminal_audit", pending)
    task = asyncio.create_task(
        client.post("/a/records", headers=bearer(gateway), content=b"payload")
    )
    await asyncio.wait_for(started.wait(), timeout=5)
    assert not gateway.http.upstream_requests
    assert body_spy == []
    assert not task.done()

    release.set()
    response = await asyncio.wait_for(task, timeout=5)
    assert response.status_code == 200
    assert upstream_of(gateway).content == b"payload"
    assert len(body_spy) == 1


TERMINAL_OUTCOMES = [
    pytest.param("allow", "ALLOW", "policy", GRANTED, id="allow"),
    pytest.param("auth", "DENY", "token", MISSING_TOKEN, id="auth-deny"),
    pytest.param("mapping", "DENY", "policy", UNKNOWN_MAPPING, id="mapping-deny"),
    pytest.param("policy", "DENY", "context", UNTRUSTED, id="policy-deny"),
    pytest.param("unavailable", "DENY", "unavailable", ENGINE_DOWN, id="unavailable"),
]


def apply_outcome(gateway, case):
    if case == "auth":
        return {}
    if case == "policy":
        gateway.http.decision = deny_body(UNTRUSTED)
    elif case == "unavailable":
        gateway.http.errors[OPA_URL] = httpx.ConnectError("refused")
    return bearer(gateway)

@pytest.mark.parametrize("case,verdict,stage,reason", TERMINAL_OUTCOMES)
@pytest.mark.parametrize("outcome", [CONFIRMED_ROLLBACK, INDETERMINATE])
async def test_audit_failure_overrides_every_outcome(
    gateway, client, capsys, body_spy, case, verdict, stage, reason, outcome
):
    headers = apply_outcome(gateway, case)
    path = "/x/records" if case == "mapping" else "/a/records"
    gateway.writer.error = AuditWriteError(outcome, "OperationalError")

    response = await client.post(path, headers=headers, content=b"payload")
    request_id = assert_denied(response, 503, AUDIT_DOWN)
    assert not body_spy

    record = record_of(gateway)
    assert (record["verdict"], record["stage"], record["reason"]) == (verdict, stage, reason)
    assert record["request_id"] == request_id
    assert not gateway.http.upstream_requests

    assert_event(
        log_lines(capsys), "audit_write_failed", request_id=request_id, verdict=verdict,
        stage=stage, reason=reason, failure_class="OperationalError", write_outcome=outcome,
    )

async def test_audit_failure_never_retries_or_adds_a_record(gateway, client):
    gateway.writer.error = AuditWriteError(CONFIRMED_ROLLBACK, "OperationalError")
    assert_denied(await get_records(gateway, client), 503, AUDIT_DOWN)
    assert len(gateway.writer.records) == 1
    assert not gateway.http.upstream_requests

# H. upstream response and failure handling
@pytest.mark.parametrize("path,expected", [("/a", "/"), ("/a/", "/"), ("/b/items/123", "/items/123")])
async def test_bare_and_nested_paths_forward_correctly(gateway, client, path, expected):
    response = await client.get(path, headers=bearer(gateway))
    assert response.status_code == 200
    assert upstream_of(gateway).url.path == expected
    assert record_of(gateway)["verdict"] == "ALLOW"

@pytest.mark.parametrize("status", [200, 201, 204, 301, 302, 307, 400, 404, 409, 429, 500, 502, 503, 504])
async def test_upstream_application_responses_pass_through(gateway, client, capsys, status):
    gateway.http.upstream_status = status
    gateway.http.upstream_body = b"" if status == 204 else b"upstream-body"
    gateway.http.upstream_headers = [(b"content-type", b"text/plain"), (b"location", b"/moved")]
    response = await get_records(gateway, client)
    assert response.status_code == status
    assert response.content == gateway.http.upstream_body
    assert len(gateway.http.upstream_requests) == 1
    assert record_of(gateway)["verdict"] == "ALLOW"
    assert events_of(log_lines(capsys), "upstream_failure") == []

async def test_binary_bodies_and_content_encoding_are_preserved(gateway, client):
    encoded = gzip.compress(b"hello world")
    gateway.http.upstream_body = encoded
    gateway.http.upstream_headers = [(b"content-encoding", b"gzip"), (b"content-type", b"application/octet-stream")]
    data = bytes(range(256))
    async with client.stream("POST", "/a/records", headers=bearer(gateway), content=data) as response:
        assert response.headers["content-encoding"] == "gzip"
        assert b"".join([chunk async for chunk in response.aiter_raw()]) == encoded
    assert upstream_of(gateway).content == data

async def test_head_response_has_no_body(gateway, client):
    gateway.http.upstream_body = b""
    response = await client.head("/a/records", headers=bearer(gateway))
    assert response.status_code == 200
    assert response.content == b""
    assert upstream_of(gateway).method == "HEAD"

@pytest.mark.parametrize(
    "error,status,reason",
    [
        (httpx.ConnectError("refused"), 502, CONNECTION_ERROR),
        (httpx.ReadError("read failed"), 502, CONNECTION_ERROR),
        (httpx.RemoteProtocolError("bad protocol"), 502, CONNECTION_ERROR),
        (httpx.ConnectTimeout("slow"), 504, UPSTREAM_TIMEOUT),
        (httpx.ReadTimeout("slow"), 504, UPSTREAM_TIMEOUT),
        (httpx.PoolTimeout("slow"), 504, UPSTREAM_TIMEOUT),
    ],
)
async def test_transport_failures_are_operational_events(gateway, client, capsys, error, status, reason):
    gateway.http.errors[UPSTREAM_A] = error
    response = await get_records(gateway, client)
    request_id = assert_denied(response, status, reason)
    assert len(gateway.http.upstream_requests) == 1
    record = record_of(gateway)
    assert (record["verdict"], record["request_id"]) == ("ALLOW", request_id)
    lines = log_lines(capsys)
    assert_event(lines, "upstream_failure", request_id=request_id, reason=reason, status=status)
    assert events_of(lines, "audit_write_failed") == []

async def test_transport_failure_hides_exception_details(gateway, client, capsys):
    token = gateway.http.access_token()
    gateway.http.errors[UPSTREAM_A] = httpx.ConnectError(f"refused {token} {LAB_SECRET}")
    response = await client.get("/a/records", headers={"Authorization": f"Bearer {token}"})
    assert_denied(response, 502, CONNECTION_ERROR)
    assert_no_secrets(response.text + json.dumps(log_lines(capsys)), token, LAB_SECRET, "refused")

# I. header isolation and request ID integrity
@pytest.mark.parametrize(
    "name",
    ["Authorization", "Cookie", "Host", "X-User", "X-Roles", "X-Device-Id",
     "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Request-ID",
     "Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Upgrade",
     "Proxy-Authenticate", "Proxy-Authorization"],
)
async def test_untrusted_and_hop_by_hop_headers_are_removed(gateway, client, name):
    headers = bearer(gateway)
    if name != "Authorization":
        values = {"Host": "evil.example", "Connection": "keep-alive"}
        headers[name] = values.get(name, "client-supplied")
    response = await client.get("/a/records", headers=headers)
    assert response.status_code == 200
    request = upstream_of(gateway)
    assert header_values(request, name) == ([b"service-a:8000"] if name == "Host" else [])
    assert request.headers["host"] == "service-a:8000"

async def test_connection_nominated_headers_are_removed(gateway, client):
    response = await client.get("/a/records", headers=[
        ("Authorization", "Bearer " + gateway.http.access_token()),
        ("Connection", "X-Hop-One, X-Hop-Two"),
        ("X-Hop-One", "1"), ("X-Hop-Two", "2"), ("X-Keep", "kept"),
    ])
    assert response.status_code == 200
    request = upstream_of(gateway)
    assert header_values(request, "x-hop-one") == []
    assert header_values(request, "x-hop-two") == []
    assert request.headers["x-keep"] == "kept"

async def test_repeated_end_to_end_headers_keep_their_order(gateway, client):
    response = await client.get("/a/records", headers=[
        ("Authorization", "Bearer " + gateway.http.access_token()),
        ("X-Trace", "one"), ("X-Trace", "two"),
    ])
    assert response.status_code == 200
    assert header_values(upstream_of(gateway), "x-trace") == [b"one", b"two"]

@pytest.mark.parametrize("count", [1, 2])
async def test_client_request_ids_are_stripped_and_replaced(gateway, client, count):
    headers = [("Authorization", "Bearer " + gateway.http.access_token())]
    headers += [("X-Request-ID", f"client-{i}" * 4) for i in range(count)]
    headers += [("x-request-id", "mixed-case")]
    response = await client.get("/a/records", headers=headers)
    assert response.status_code == 200
    assert header_values(upstream_of(gateway), "x-request-id") == []
    assert header_values(response, "x-request-id") == [record_of(gateway)["request_id"].encode()]

async def test_upstream_response_request_ids_are_replaced(gateway, client):
    gateway.http.upstream_headers = [
        (b"content-type", b"text/plain"),
        (b"x-request-id", b"upstream-one"),
        (b"x-request-id", b"upstream-two"),
        (b"set-cookie", b"a=1; Path=/"),
        (b"set-cookie", b"b=2; Path=/"),
        (b"connection", b"X-Hop"), (b"x-hop", b"drop"),
    ]
    response = await get_records(gateway, client)
    assert header_values(response, "x-request-id") == [record_of(gateway)["request_id"].encode()]
    assert header_values(response, "set-cookie") == [b"a=1; Path=/", b"b=2; Path=/"]
    assert header_values(response, "x-hop") == []

async def test_each_request_receives_a_distinct_request_id(gateway, client):
    ids = []
    for _ in range(3):
        response = await get_records(gateway, client)
        ids.append(response.headers["x-request-id"])
    assert len(set(ids)) == 3
    assert set(ids) == {r["request_id"] for r in gateway.writer.records}

# J. session expiry and repeated requests
@pytest.mark.parametrize("elapsed,allowed", [(0.0, True), (299.0, True), (300.0, False), (400.0, False)])
async def test_browser_session_expiry_boundary(gateway, client, elapsed, allowed):
    await sign_in(gateway, client)
    gateway.wall.advance(elapsed)
    response = await client.get("/a/records")
    if allowed:
        assert response.status_code == 200
    else:
        assert_denied(response, 401, MISSING_TOKEN)
        assert not gateway.http.introspections

async def test_login_transaction_lifetime_is_independent(gateway, client):
    start = await login(client)
    state, code = gateway.http.arm(start)
    gateway.mono.advance(120.0)
    callback = await client.get("/auth/callback", params={"code": code, "state": state})
    assert callback.status_code == 400
    assert "login transaction invalid" in callback.text
    assert gateway.http.token_requests == []
    assert client.cookies.get(SESSION_COOKIE) is None

async def test_access_token_leeway_is_not_session_leeway(gateway, client):
    assert (await get_records(gateway, client, exp=NOW - 20)).status_code == 200
    for age in (30, 31):
        response = await get_records(gateway, client, exp=NOW - age)
        assert_denied(response, 401, "token expired")
    assert len(gateway.http.introspections) == 1

async def test_logout_then_reuse_of_the_previous_session(gateway, client):
    _, callback = await sign_in(gateway, client)
    session_id = client.cookies.get(SESSION_COOKIE)
    csrf = csrf_of(callback)
    assert (await client.post("/auth/logout", headers={"X-CSRF-Token": csrf})).status_code == 204
    response = await client.get("/a/records", headers={"Cookie": f"{SESSION_COOKIE}={session_id}"})
    assert_denied(response, 401, MISSING_TOKEN)
    assert (await client.post("/auth/logout", headers={"X-CSRF-Token": csrf})).status_code == 401

async def test_repeated_bearer_requests_introspect_every_time(gateway, client):
    token = gateway.http.access_token()
    for _ in range(4):
        response = await client.get("/a/records", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
    assert len(gateway.http.introspections) == len(gateway.http.opa_requests) == 4
    assert len(gateway.writer.records) == len(records_by_id(gateway)) == 4

# K. concurrent request isolation
async def test_concurrent_requests_stay_isolated(gateway, client):
    def decide(payload):
        if payload["context"]["device_trusted"] is not True:
            return deny_body(UNTRUSTED)
        if payload["resource"] == "service-b" and payload["action"] == "write":
            return deny_body(DEFAULT_DENY)
        return ALLOW_BODY

    gateway.http.decision_fn = decide
    alice = bearer(gateway)
    bob = bearer(gateway, sub="bob-id", preferred_username="bob",
                 realm_access={"roles": ["service_b_user"]})
    mallory = bearer(gateway, sub="mal-id", preferred_username="mallory", device_trusted=False)

    responses = await asyncio.gather(
        client.get("/a/records", headers=alice),
        client.get("/b/items", headers=bob),
        client.post("/a/records", headers=alice, content=b"alice-body"),
        client.put("/b/items", headers=bob, content=b"bob-body"),
        client.get("/a/records", headers=mallory),
    )
    assert [r.status_code for r in responses] == [200, 200, 200, 403, 403]

    ids = [r.headers["x-request-id"] for r in responses]
    assert len(set(ids)) == 5
    records = records_by_id(gateway)
    assert set(records) == set(ids)
    assert records[ids[0]]["username"] == "alice"
    assert records[ids[1]]["username"] == "bob"
    assert records[ids[3]]["reason"] == DEFAULT_DENY
    assert records[ids[4]]["reason"] == UNTRUSTED
    assert records[ids[4]]["username"] == "mallory"

    sent = Counter((r.method, r.url.host, r.content) for r in gateway.http.upstream_requests)
    assert sent == Counter([
        ("GET", "service-a", b""),
        ("GET", "service-b", b""),
        ("POST", "service-a", b"alice-body"),
    ])
    assert len(gateway.writer.records) == len(gateway.http.opa_requests) == 5
    for req in gateway.http.opa_requests:
        subject = json.loads(req.content)["input"]["subject"]
        expected = "service_b_user" if subject["user"] == "bob" else "service_a_user"
        assert subject["roles"] == [expected]
    runtime = gateway.app.state.runtime
    for shared in (runtime.identity_http, runtime.policy_http, runtime.upstream_http):
        assert not shared.is_closed

async def test_concurrent_browsers_do_not_share_cookies(gateway, client):
    # Two independent cookie jars, one running application and one session store.
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway.app), base_url=BASE) as bob:
        await sign_in(gateway, client)
        await sign_in(gateway, bob)
        assert client.cookies[SESSION_COOKIE] != bob.cookies[SESSION_COOKIE]
        first, second = await asyncio.gather(client.get("/a/records"), bob.get("/a/records"))
        assert first.status_code == second.status_code == 200
        assert first.headers["x-request-id"] != second.headers["x-request-id"]
        assert gateway.pool.open.call_count == 1

# L. Lifecycle and reliability
def test_construction_surface_and_disabled_docs():
    app = main.create_app()
    assert surface(app) == CONSTRUCTION_SURFACE
    assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None

async def test_repeated_lifespans_receive_fresh_runtime(gateway):
    app = gateway.app
    seen = []
    for _ in range(2):
        async with running(app) as browser:
            assert surface(app) == RUNNING_SURFACE
            seen.append(app.state.runtime)
            assert (await browser.get("/healthz")).status_code == 200
        assert surface(app) == CONSTRUCTION_SURFACE
        assert app.state.runtime is None
    assert seen[0] is not seen[1]
    assert seen[0].sessions is not seen[1].sessions
    for runtime in seen:
        assert all(c.is_closed for c in (runtime.identity_http, runtime.policy_http, runtime.upstream_http))
    assert gateway.pool.close.call_count == 2

async def test_healthz_and_auth_routes_keep_precedence(gateway, client):
    health = await client.get("/healthz")
    assert health.status_code == 200
    assert not gateway.writer.records
    assert (await login(client)).status_code == 303
    assert not gateway.writer.records
    denied = await client.get("/auth/login", headers=bearer(gateway))
    assert_denied(denied, 403, UNKNOWN_MAPPING)
    assert record_of(gateway)["resource"] is None

async def test_root_path_is_not_a_protected_request(gateway, client):
    assert (await client.get("/")).status_code == 404
    assert not gateway.writer.records

async def test_cancellation_propagates_after_the_audit(gateway, client, monkeypatch):
    started = asyncio.Event()

    async def blocking(*args, **kwargs):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(protected, "forward_request", blocking)
    task = asyncio.create_task(get_records(gateway, client))
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=5)
    assert len(gateway.writer.records) == 1

async def test_programming_errors_stay_visible(gateway, client, monkeypatch):
    monkeypatch.setattr(enforcement, "map_request", Mock(side_effect=RuntimeError("defect")))
    with pytest.raises(RuntimeError, match="defect"):
        await get_records(gateway, client)
    assert not gateway.writer.records

# M. operational logging and secrecy
async def test_log_families_stay_separate(gateway, client, capsys):
    refused = await login(client, token="wrong")
    assert refused.status_code == 403
    gateway.writer.error = AuditWriteError(INDETERMINATE, "OperationalError")
    assert_denied(await get_records(gateway, client), 503, AUDIT_DOWN)
    gateway.writer.error = None
    gateway.http.errors[UPSTREAM_A] = httpx.ConnectError("refused")
    assert_denied(await get_records(gateway, client), 502, CONNECTION_ERROR)

    lines = log_lines(capsys)
    assert [line["event"] for line in lines] == [
        "login_refused", "audit_write_failed", "upstream_failure",
    ]
    assert lines[1]["write_outcome"] == INDETERMINATE
    assert lines[2]["status"] == 502
    assert all(REQUEST_ID_SHAPE.fullmatch(line["request_id"]) for line in lines)

async def test_logs_and_responses_carry_no_secrets(gateway, client, capsys):
    start, callback = await sign_in(gateway, client)
    session_id = client.cookies.get(SESSION_COOKIE)
    csrf = csrf_of(callback)
    token = gateway.http.issued["access_token"]
    gateway.writer.error = AuditWriteError(CONFIRMED_ROLLBACK, "OperationalError")
    denied = await client.post("/a/records", content=b"secret-body", headers={"X-CSRF-Token": csrf})
    gateway.writer.error = None
    gateway.http.errors[UPSTREAM_A] = httpx.ReadTimeout(f"slow {token}")
    failed = await client.get("/a/records")

    assert_denied(denied, 503, AUDIT_DOWN)
    assert_denied(failed, 504, UPSTREAM_TIMEOUT)
    rendered = (
        start.headers["location"] + callback.text.replace(csrf, "", 1) + denied.text + failed.text
        + json.dumps(log_lines(capsys)) + json.dumps(gateway.writer.records)
    )
    assert_no_secrets(
        rendered, token, gateway.http.issued["id_token"], LAB_SECRET, PEP_SECRET,
        DB_PASSWORD, REG_TOKEN, session_id, csrf, "secret-body",
    )
