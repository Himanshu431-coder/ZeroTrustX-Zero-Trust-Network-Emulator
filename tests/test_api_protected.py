"""Protected route integration with simulated network and database boundaries."""

import asyncio
import gzip
import hashlib
import json
import re
import secrets
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, create_autospec
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient
from starlette.requests import Request

from app.api import main, protected
from app.audit.errors import CONFIRMED_ROLLBACK, INDETERMINATE, AuditWriteError
from app.audit.validation import validate_record
from app.auth import SessionError
from app.auth.pkce import generate_code_challenge

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


BASE = "http://localhost:8000"
ISSUER = "http://localhost:8080/realms/ztx"
INTROSPECT = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token/introspect"
TOKEN_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token"
OPA = "http://opa:8181/v1/data/ztx/authz/decision"
UPSTREAM_A = "http://service-a:8000"
UPSTREAM_B = "http://service-b:8000"
CALLBACK_URI = BASE + "/auth/callback"
LAB_CLIENT = "ztx-lab-device"
PEP_CLIENT = "ztx-pep"
LAB_SECRET = "synthetic-lab-secret"
PEP_SECRET = "synthetic-pep-secret"
DEVICE_ID = "lab-host-01"
REG_TOKEN = "synthetic-registration-token"
KID = "pep5-key"
SESSION_COOKIE = "ztx_session"

GRANTED = "granted by role permission"
UNTRUSTED = "untrusted device"
DEFAULT_DENY = "no rule grants this action (deny by default)"
ENGINE_DOWN = "policy engine unavailable"
EVAL_ERROR = "policy evaluation error"
UNKNOWN_MAPPING = "unknown resource or method"
AUDIT_DOWN = "audit storage unavailable"
CONNECTION_ERROR = "upstream connection error"
UPSTREAM_TIMEOUT = "upstream timeout"

ALLOW_BODY = {"result": {"allow": True, "reason": GRANTED}}
REQUEST_ID_SHAPE = re.compile(r"[0-9a-f]{32}")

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
    "PEP_DB_PASSWORD": "synthetic-db-password",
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


def surface(app):
    return [(route.path, route.methods) for route in app.routes]


class Boundary:
    """One in-memory dispatcher for every outbound HTTP boundary."""

    def __init__(self, key):
        self.key = key
        self.now = int(time.time())
        self.active = True
        self.decision = ALLOW_BODY
        self.status = 200
        self.body = b"upstream-body"
        self.headers = [(b"content-type", b"text/plain")]
        self.errors = {}
        self.codes = {}
        self.introspect_requests = []
        self.opa_requests = []
        self.upstream_requests = []

    def arm(self, redirect):
        params = parse_qs(urlsplit(redirect.headers["location"]).query)
        code = "code-" + secrets.token_urlsafe(9)
        self.codes[code] = (params["code_challenge"][0], params["nonce"][0])
        return params["state"][0], code

    def sign(self, **claims):
        payload = {"iss": ISSUER, "sub": "alice-id", "iat": self.now, "exp": self.now + 300}
        payload.update(claims)
        return jwt.encode(payload, self.key, algorithm="RS256", headers={"kid": KID})

    def access_token(self, **overrides):
        claims = dict(aud=PEP_CLIENT, preferred_username="alice", device_trusted=True,
                      realm_access={"roles": ["service_a_user"]})
        return self.sign(**(claims | overrides))

    async def handle(self, request):
        await request.aread()
        url = str(request.url)
        if url == INTROSPECT:
            self.introspect_requests.append(request)
            return httpx.Response(200, json={"active": self.active})
        if url == OPA:
            self.opa_requests.append(request)
            if OPA in self.errors:
                raise self.errors[OPA]
            return httpx.Response(200, json=self.decision)
        if url == TOKEN_URL:
            form = parse_qs(request.content.decode())
            challenge, nonce = self.codes.pop(form["code"][0])
            assert form["redirect_uri"] == [CALLBACK_URI]
            assert generate_code_challenge(form["code_verifier"][0]) == challenge
            return httpx.Response(200, json={
                "access_token": self.access_token(),
                "id_token": self.sign(aud=LAB_CLIENT, azp=LAB_CLIENT, nonce=nonce),
                "expires_in": 300,
            })
        for base in (UPSTREAM_A, UPSTREAM_B):
            if url.startswith(base + "/") or url == base:
                self.upstream_requests.append(request)
                error = self.errors.get(base)
                if error is not None:
                    raise error
                return httpx.Response(self.status, stream=httpx.ByteStream(self.body), headers=self.headers)
        raise AssertionError(f"unexpected outbound request: {url}")


class Writer:
    """Stands in for the database writer and validates every record."""

    def __init__(self):
        self.records = []
        self.error = None

    def __call__(self, record_fields):
        self.records.append(dict(record_fields))
        validate_record(record_fields)
        if self.error is not None:
            raise self.error
        return 1


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def env(monkeypatch, key):
    for name, value in VALID_ENV.items():
        monkeypatch.setenv(name, value)

    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    entry.update({"kid": KID, "alg": "RS256", "use": "sig"})

    def fake_fetch(self):
        self._last_successful_fetch = time.monotonic()
        return {"keys": [entry]}

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)

    boundary = Boundary(key)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", boundary.handle)

    pool = Mock()
    monkeypatch.setattr(main, "open_pool", pool.open)
    monkeypatch.setattr(main, "close_pool", pool.close)

    writer = Writer()
    fallbacks, upstream_logs = [], []
    monkeypatch.setattr("app.api.audit_gate.write_audit", writer)
    monkeypatch.setattr("app.api.audit_gate.log_audit_fallback", lambda **kw: fallbacks.append(kw))
    monkeypatch.setattr("app.api.protected.log_upstream_failure", lambda **kw: upstream_logs.append(kw))

    return SimpleNamespace(
        app=main.create_app(), boundary=boundary, writer=writer,
        fallbacks=fallbacks, upstream_logs=upstream_logs, pool=pool,
    )


@asynccontextmanager
async def running(app):
    async with app.router.lifespan_context(app), httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=BASE
    ) as client:
        yield client


@pytest.fixture
async def client(env):
    async with running(env.app) as browser:
        yield browser


def bearer(env, **overrides):
    return {"Authorization": "Bearer " + env.boundary.access_token(**overrides)}


async def get_records(env, client):
    return await client.get("/a/records", headers=bearer(env))


async def login(client):
    return await client.post(
        "/auth/login", headers={"Origin": BASE},
        data={"device_id": DEVICE_ID, "registration_token": REG_TOKEN},
    )


def deny_body(reason):
    return {"result": {"allow": False, "reason": reason}}


def record_of(env):
    [record] = env.writer.records
    return record


def upstream_of(env):
    [request] = env.boundary.upstream_requests
    return request


def header_values(response, name):
    return [v for k, v in response.headers.raw if k.lower() == name.lower().encode()]


def assert_denied(response, status, reason):
    assert response.status_code == status
    body = response.json()
    assert body["verdict"] == "DENY"
    assert body["reason"] == reason
    assert REQUEST_ID_SHAPE.fullmatch(body["request_id"])
    assert response.headers["x-request-id"] == body["request_id"]


# route registration
def test_construction_registers_fixed_and_protected_routes():
    assert surface(main.create_app()) == CONSTRUCTION_SURFACE


def test_documentation_endpoints_stay_disabled():
    app = main.create_app()
    assert app.docs_url is None
    assert app.redoc_url is None
    assert app.openapi_url is None


async def test_running_surface_and_repeated_cycles(env):
    for _ in range(2):
        async with running(env.app):
            assert surface(env.app) == RUNNING_SURFACE
        assert surface(env.app) == CONSTRUCTION_SURFACE
    assert env.pool.close.call_count == 2


async def test_healthz_remains_independent(env, client):
    response = await client.get("/healthz")
    assert response.status_code == 200
    assert env.writer.records == []
    assert env.boundary.upstream_requests == []


async def test_login_route_keeps_precedence(env, client):
    response = await login(client)
    assert response.status_code == 303
    assert env.writer.records == []
    assert env.boundary.upstream_requests == []


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/auth/login"),
        ("POST", "/auth/callback"),
        ("GET", "/auth/logout"),
        ("OPTIONS", "/auth/login"),
        ("DELETE", "/auth/logout"),
    ],
)
async def test_wrong_methods_on_auth_paths_are_audited_denials(env, client, method, path):
    response = await client.request(method, path, headers=bearer(env))
    assert_denied(response, 403, UNKNOWN_MAPPING)
    assert record_of(env)["resource"] is None
    assert env.boundary.upstream_requests == []


@pytest.mark.parametrize("method", ["OPTIONS", "TRACE", "CONNECT", "PROPFIND", "BREW"])
async def test_unsupported_methods_reach_enforcement(env, client, method):
    response = await client.request(method, "/a/records", headers=bearer(env))
    assert_denied(response, 403, UNKNOWN_MAPPING)
    record = record_of(env)
    assert (record["resource"], record["action"]) == ("service-a", None)
    assert env.boundary.upstream_requests == []


@pytest.mark.parametrize("path,base", [("/a", UPSTREAM_A), ("/b", UPSTREAM_B)])
async def test_bare_service_paths_are_audited_and_forwarded(env, client, path, base):
    response = await client.get(path, headers=bearer(env))
    assert response.status_code == 200
    assert str(upstream_of(env).url) == base + "/"
    assert record_of(env)["verdict"] == "ALLOW"


async def test_root_path_is_not_a_protected_request(env, client):
    response = await client.get("/")
    assert response.status_code == 404
    assert env.writer.records == []


async def test_applications_do_not_share_runtime(env):
    other = main.create_app()
    async with running(env.app) as first, running(other) as second:
        assert first is not second
        assert env.app.state.runtime is not other.state.runtime
        assert env.app.state.runtime.sessions is not other.state.runtime.sessions
        assert (await first.get("/healthz")).status_code == 200
        assert (await second.get("/healthz")).status_code == 200


async def test_unknown_service_never_selects_a_client_host(env, client):
    response = await client.get("/evil.example/x", headers=bearer(env))
    assert_denied(response, 403, UNKNOWN_MAPPING)
    assert env.boundary.upstream_requests == []


# enforcement integration
async def test_enforcement_receives_the_original_request_and_runtime(env, client, monkeypatch):
    from app.api import enforcement

    spy = AsyncMock(wraps=protected.enforce_request)
    monkeypatch.setattr(protected, "enforce_request", spy)
    response = await client.get("/b/items/7", headers=bearer(env))
    assert response.status_code == 200
    spy.assert_awaited_once()
    args, kwargs = spy.call_args
    assert isinstance(args[0], Request)
    assert kwargs["service"] == "b"
    assert kwargs["runtime"] is env.app.state.runtime
    assert enforcement.enforce_request is not protected.enforce_request


@pytest.mark.parametrize(
    "mode,status,reason",
    [
        ("missing", 401, "missing token"),
        ("invalid", 401, "invalid token"),
        ("csrf", 400, "csrf validation failed"),
        ("unknown", 403, UNKNOWN_MAPPING),
        ("deny", 403, DEFAULT_DENY),
        ("down", 503, ENGINE_DOWN),
    ],
)
async def test_denials_are_returned_without_forwarding(env, client, mode, status, reason):
    headers = bearer(env)
    path, method = "/a/records", "GET"
    if mode == "missing":
        headers = {}
    elif mode == "invalid":
        headers = bearer(env, aud="account")
    elif mode == "csrf":
        method = "POST"
        session = env.app.state.runtime.sessions.create(
            access_token=env.boundary.access_token(), expires_at=env.boundary.now + 300
        )
        headers = {"Cookie": f"{SESSION_COOKIE}={session.session_id}"}
    elif mode == "unknown":
        path = "/x/records"
    elif mode == "deny":
        env.boundary.decision = deny_body(DEFAULT_DENY)
    else:
        env.boundary.errors[OPA] = httpx.ConnectError("refused")

    response = await client.request(method, path, headers=headers, content=b"payload")
    assert_denied(response, status, reason)
    assert env.boundary.upstream_requests == []
    assert len(env.writer.records) == 1


async def test_denial_response_object_is_returned_unchanged(env, client, monkeypatch):
    captured = []
    real = protected.enforce_request

    async def observe(*args, **kwargs):
        result = await real(*args, **kwargs)
        captured.append(result)
        return result

    monkeypatch.setattr(protected, "enforce_request", observe)
    forward = AsyncMock(side_effect=AssertionError("must not forward a denial"))
    monkeypatch.setattr(protected, "forward_request", forward)

    response = await client.get("/a/records")
    assert_denied(response, 401, "missing token")
    assert captured[0].response is not None
    assert response.status_code == captured[0].response.status_code
    assert response.json() == json.loads(captured[0].response.body)
    forward.assert_not_called()


@pytest.fixture
def body_spy(monkeypatch):
    spy = create_autospec(Request.body, side_effect=Request.body)
    monkeypatch.setattr(Request, "body", spy)
    return spy


async def test_denial_never_reads_the_request_body(env, client, body_spy):
    response = await client.post("/a/records", content=b"secret-payload")
    assert_denied(response, 401, "missing token")
    body_spy.assert_not_called()


# successful forwarding
@pytest.mark.parametrize("service,base", [("a", UPSTREAM_A), ("b", UPSTREAM_B)])
async def test_both_services_forward_to_their_fixed_upstream(env, client, service, base):
    response = await client.get(f"/{service}/records", headers=bearer(env))
    assert response.status_code == 200
    assert str(upstream_of(env).url) == base + "/records"
    assert record_of(env)["resource"] == f"service-{service}"


@pytest.mark.parametrize(
    "method,action",
    [
        ("GET", "read"), ("HEAD", "read"), ("POST", "write"),
        ("PUT", "write"), ("PATCH", "write"), ("DELETE", "write"),
    ],
)
async def test_every_supported_method_is_forwarded(env, client, method, action):
    if method == "HEAD":
        env.boundary.body = b""
    response = await client.request(method, "/a/records", headers=bearer(env), content=b"data")
    assert response.status_code == 200
    request = upstream_of(env)
    assert request.method == method
    assert json.loads(env.boundary.opa_requests[0].content)["input"]["action"] == action
    assert record_of(env)["action"] == action


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/a/records", "/records"),
        ("/b/items/123", "/items/123"),
        ("/a/", "/"),
        ("/a", "/"),
        ("/a/deep/nested/tree/leaf", "/deep/nested/tree/leaf"),
        ("/a//double", "//double"),
    ],
)
async def test_path_rewriting(env, client, path, expected):
    response = await client.get(path, headers=bearer(env))
    assert response.status_code == 200
    assert upstream_of(env).url.path == expected


@pytest.mark.parametrize("path", ["/%61/records", "/a%2Frecords"])
async def test_encoded_service_is_not_a_literal_mapping(env, client, path):
    response = await client.get(path, headers=bearer(env))
    assert_denied(response, 403, UNKNOWN_MAPPING)
    assert record_of(env)["resource"] is None
    assert env.boundary.upstream_requests == []


async def test_encoded_separator_is_preserved(env, client):
    response = await client.get("/a/re%2Fcords", headers=bearer(env))
    assert response.status_code == 200
    assert upstream_of(env).url.raw_path == b"/re%2Fcords"


async def test_encoded_query_and_control_characters_are_not_decoded(env, client):
    response = await client.get("/a/x%3Fy%00z", headers=bearer(env))
    assert response.status_code == 200
    assert upstream_of(env).url.raw_path == b"/x%3Fy%00z"


@pytest.mark.parametrize(
    "query",
    [
        "a=1&b=2",
        "a=1&a=2&a=3",
        "empty=&blank",
        "q=hello%20world&x=%2F",
        "z=last&a=first",
    ],
)
async def test_query_string_is_forwarded_verbatim(env, client, query):
    response = await client.get(f"/a/records?{query}", headers=bearer(env))
    assert response.status_code == 200
    assert upstream_of(env).url.query == query.encode()


@pytest.mark.parametrize(
    "body",
    [b"", b'{"name":"alice"}', bytes(range(256))],
)
async def test_request_body_bytes_are_preserved(env, client, body):
    response = await client.post(
        "/a/records", headers=bearer(env), content=body,
    )
    assert response.status_code == 200
    assert upstream_of(env).content == body


async def test_raw_header_multiplicity_is_forwarded(env, client):
    headers = [
        ("Authorization", f"Bearer {env.boundary.access_token()}"),
        ("X-Trace", "one"),
        ("X-Trace", "two"),
        ("Accept", "application/json"),
    ]
    response = await client.get("/a/records", headers=headers)
    assert response.status_code == 200
    request = upstream_of(env)
    assert [v for k, v in request.headers.raw if k == b"x-trace"] == [b"one", b"two"]
    assert "authorization" not in request.headers
    assert request.headers["host"] == "service-a:8000"


async def test_forwarding_uses_the_runtime_upstream_client(env, client, monkeypatch):
    forward = AsyncMock(wraps=protected.forward_request)
    monkeypatch.setattr(protected, "forward_request", forward)
    response = await get_records(env, client)
    assert response.status_code == 200
    forward.assert_awaited_once()
    (http,), kwargs = forward.call_args
    assert http is env.app.state.runtime.upstream_http
    assert kwargs["service"] == "service-a"
    assert kwargs["request_id"] == record_of(env)["request_id"]
    assert response.headers["x-request-id"] == kwargs["request_id"]


async def test_client_supplied_request_id_is_never_used(env, client):
    headers = {**bearer(env), "X-Request-ID": "f" * 32}
    response = await client.get("/a/records", headers=headers)
    assert response.status_code == 200
    assert response.headers["x-request-id"] != "f" * 32
    assert response.headers["x-request-id"] == record_of(env)["request_id"]
    assert "x-request-id" not in upstream_of(env).headers


# response preservation
@pytest.mark.parametrize(
    "status",
    [200, 201, 204, 301, 302, 307, 308, 400, 401, 403, 404, 409, 429, 500, 502, 503, 504],
)
async def test_upstream_statuses_pass_through(env, client, status):
    env.boundary.status = status
    env.boundary.body = b"" if status in (204, 304) else b"upstream-body"
    env.boundary.headers = [(b"content-type", b"text/plain"), (b"location", b"/moved")]
    response = await get_records(env, client)
    assert response.status_code == status
    assert response.content == env.boundary.body
    assert len(env.boundary.upstream_requests) == 1
    assert record_of(env)["verdict"] == "ALLOW"
    assert env.upstream_logs == []


async def test_binary_response_body_is_preserved(env, client):
    env.boundary.body = bytes(range(256))
    env.boundary.headers = [(b"content-type", b"application/octet-stream")]
    response = await get_records(env, client)
    assert response.content == bytes(range(256))
    assert response.headers["content-type"] == "application/octet-stream"


async def test_content_encoding_and_body_stay_consistent(env, client):
    encoded = gzip.compress(b"hello world")
    env.boundary.body = encoded
    env.boundary.headers = [(b"content-encoding", b"gzip"), (b"content-type", b"text/plain")]
    async with client.stream("GET", "/a/records", headers=bearer(env)) as response:
        assert response.headers["content-encoding"] == "gzip"
        assert b"".join([chunk async for chunk in response.aiter_raw()]) == encoded


async def test_repeated_and_hop_by_hop_response_headers(env, client):
    env.boundary.headers = [
        (b"set-cookie", b"a=1; Path=/"),
        (b"set-cookie", b"b=2; Path=/"),
        (b"connection", b"X-Hop"),
        (b"x-hop", b"drop"),
        (b"transfer-encoding", b"chunked"),
        (b"x-request-id", b"upstream-value"),
        (b"content-type", b"text/plain"),
    ]
    response = await get_records(env, client)
    assert header_values(response, "set-cookie") == [b"a=1; Path=/", b"b=2; Path=/"]
    assert header_values(response, "x-hop") == []
    assert header_values(response, "connection") == []
    assert header_values(response, "x-request-id") == [record_of(env)["request_id"].encode()]


async def test_head_response_has_no_body(env, client):
    env.boundary.body = b""
    response = await client.head("/a/records", headers=bearer(env))
    assert response.status_code == 200
    assert response.content == b""
    assert upstream_of(env).method == "HEAD"


# transport failures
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
async def test_transport_failures_are_classified_and_logged_once(env, client, error, status, reason):
    env.boundary.errors[UPSTREAM_A] = error
    response = await get_records(env, client)
    assert_denied(response, status, reason)
    assert env.upstream_logs == [dict(
        request_id=response.headers["x-request-id"], reason=reason, status=status,
    )]
    assert len(env.boundary.upstream_requests) == 1
    assert record_of(env)["verdict"] == "ALLOW"
    assert env.fallbacks == []


async def test_transport_failure_does_not_leak_details(env, client):
    secret = env.boundary.access_token()
    env.boundary.errors[UPSTREAM_A] = httpx.ConnectError(f"refused {secret} {LAB_SECRET}")
    response = await get_records(env, client)
    assert_denied(response, 502, CONNECTION_ERROR)
    rendered = response.text + str(response.headers) + json.dumps(env.upstream_logs)
    assert secret not in rendered
    assert LAB_SECRET not in rendered
    assert "refused" not in rendered


async def test_ordinary_upstream_errors_are_not_transport_failures(env, client):
    env.boundary.status = 503
    env.boundary.body = b"service unavailable"
    response = await get_records(env, client)
    assert response.status_code == 503
    assert response.content == b"service unavailable"
    assert env.upstream_logs == []


# audit ordering
def pause_gate(monkeypatch):
    """Hold the real terminal gate open until the test releases it."""
    from app.api import enforcement

    started, release = asyncio.Event(), asyncio.Event()
    real = enforcement.record_terminal_audit

    async def pending(record):
        started.set()
        await release.wait()
        return await real(record)

    monkeypatch.setattr(enforcement, "record_terminal_audit", pending)
    return started, release


async def test_forwarding_and_body_read_wait_for_audit_confirmation(env, client, monkeypatch, body_spy):
    started, release = pause_gate(monkeypatch)

    task = asyncio.create_task(
        client.post("/a/records", headers=bearer(env), content=b"payload")
    )
    await asyncio.wait_for(started.wait(), timeout=5)
    assert env.boundary.upstream_requests == []
    body_spy.assert_not_called()
    assert not task.done()

    release.set()
    response = await asyncio.wait_for(task, timeout=5)
    assert response.status_code == 200
    assert upstream_of(env).content == b"payload"
    body_spy.assert_awaited_once()


@pytest.mark.parametrize("outcome", [CONFIRMED_ROLLBACK, INDETERMINATE])
async def test_audit_failure_blocks_forwarding(env, client, outcome, body_spy):
    env.writer.error = AuditWriteError(outcome, "OperationalError")
    response = await client.post("/a/records", headers=bearer(env), content=b"payload")
    assert_denied(response, 503, AUDIT_DOWN)
    assert env.boundary.upstream_requests == []
    assert len(env.writer.records) == 1
    body_spy.assert_not_called()
    assert len(env.fallbacks) == 1
    assert env.fallbacks[0]["write_outcome"] == outcome
    assert env.fallbacks[0]["verdict"] == "ALLOW"
    assert env.upstream_logs == []


async def test_upstream_failure_creates_no_second_audit_row(env, client):
    env.boundary.errors[UPSTREAM_A] = httpx.ConnectError("refused")
    response = await get_records(env, client)
    assert response.status_code == 502
    assert len(env.writer.records) == 1
    assert env.fallbacks == []


# isolation and reliability
async def test_shared_clients_remain_open(env, client):
    await get_records(env, client)
    runtime = env.app.state.runtime
    for shared in (runtime.identity_http, runtime.policy_http, runtime.upstream_http):
        assert not shared.is_closed


async def test_cancellation_propagates(env, client, monkeypatch):
    started = asyncio.Event()

    async def blocking(*args, **kwargs):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(protected, "forward_request", blocking)
    task = asyncio.create_task(get_records(env, client))
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=5)
    assert len(env.writer.records) == 1


async def test_concurrent_requests_keep_independent_ids_and_bodies(env, client):
    alice = bearer(env)
    bob = bearer(env, sub="bob-id", preferred_username="bob")

    first, second = await asyncio.gather(
        client.post("/a/records", headers=alice, content=b"alice-body"),
        client.post("/b/items", headers=bob, content=b"bob-body"),
    )
    assert first.status_code == second.status_code == 200
    assert first.headers["x-request-id"] != second.headers["x-request-id"]
    sent = {r.content: r.url.host for r in env.boundary.upstream_requests}
    assert sent == {b"alice-body": "service-a", b"bob-body": "service-b"}
    users = {r["request_id"]: r["username"] for r in env.writer.records}
    assert users[first.headers["x-request-id"]] == "alice"
    assert users[second.headers["x-request-id"]] == "bob"


def test_protected_module_has_no_direct_policy_or_audit_dependency():
    for name in (
        "authenticate_request", "map_request", "build_trusted_input",
        "request_access", "query_opa", "write_audit", "record_terminal_audit",
        "build_audit_record", "elapsed_ms", "new_request_id",
    ):
        assert not hasattr(protected, name)


# real end-to-end coverage
async def test_full_bearer_flow_through_every_real_module(env, client):
    response = await client.post(
        "/a/records?expand=all", headers=bearer(env), content=b'{"n":1}'
    )
    assert response.status_code == 200
    assert response.content == b"upstream-body"

    assert len(env.boundary.introspect_requests) == 1
    assert len(env.boundary.opa_requests) == 1
    payload = json.loads(env.boundary.opa_requests[0].content)["input"]
    assert payload == {
        "subject": {"user": "alice", "roles": ["service_a_user"]},
        "resource": "service-a", "action": "write",
        "context": {"device_trusted": True, "hour": payload["context"]["hour"]},
    }
    record = record_of(env)
    assert (record["verdict"], record["stage"], record["reason"]) == ("ALLOW", "policy", GRANTED)
    assert record["request_id"] == response.headers["x-request-id"]
    assert 0 <= payload["context"]["hour"] <= 23
    assert env.fallbacks == [] and env.upstream_logs == []


async def test_bff_login_then_protected_request_then_logout(env, client):
    start = await login(client)
    assert start.status_code == 303
    state, code = env.boundary.arm(start)

    callback = await client.get(f"/auth/callback?code={code}&state={state}")
    assert callback.status_code == 200
    session_id = client.cookies.get(SESSION_COOKIE)
    assert session_id

    response = await client.get("/a/records")
    assert response.status_code == 200
    assert record_of(env)["username"] == "alice"
    assert upstream_of(env).url.path == "/records"

    csrf = env.app.state.runtime.sessions.resolve(session_id).csrf_token
    out = await client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert out.status_code == 204
    with pytest.raises(SessionError):
        env.app.state.runtime.sessions.resolve(session_id)
    assert len(env.writer.records) == 1


@pytest.mark.parametrize(
    "mode,status,reason",
    [
        ("inactive", 401, "session not active"),
        ("policy", 403, UNTRUSTED),
        ("opa-down", 503, EVAL_ERROR),
        ("audit", 503, AUDIT_DOWN),
        ("upstream", 502, CONNECTION_ERROR),
    ],
)
async def test_real_failure_flows(env, client, mode, status, reason):
    if mode == "inactive":
        env.boundary.active = False
    elif mode == "policy":
        env.boundary.decision = deny_body(UNTRUSTED)
    elif mode == "opa-down":
        env.boundary.decision = {"result": {"allow": "true", "reason": GRANTED}}
    elif mode == "audit":
        env.writer.error = AuditWriteError(INDETERMINATE, "OperationalError")
    else:
        env.boundary.errors[UPSTREAM_A] = httpx.ConnectError("refused")

    response = await get_records(env, client)
    assert_denied(response, status, reason)
    assert len(env.writer.records) == 1
    if mode != "upstream":
        assert env.boundary.upstream_requests == []
