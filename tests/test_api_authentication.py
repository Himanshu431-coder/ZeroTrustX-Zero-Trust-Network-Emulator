"""Protected-request authentication with simulated JWKS and Keycloak endpoints."""

import asyncio
import base64
import dataclasses
import hashlib
import json
import threading
import time
import traceback
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient
from starlette.requests import Request

from app.api import authentication
from app.api.authentication import AuthenticationFailure, authenticate_request
from app.api.context import build_audit_record
from app.api.main import Runtime
from app.audit.validation import validate_record
from app.auth import LoginTransactionStore, SessionStore, parse_device_registry
from app.auth.login import SESSION_COOKIE
from app.core import load_settings
from app.security import tokens as security_tokens
from app.security.credentials import BEARER, SESSION
from app.security.errors import IdentityUnavailable
from app.security.tokens import build_jwks_client

ISSUER = "http://localhost:8080/realms/ztx"
PEP_CLIENT = "ztx-pep"
PEP_SECRET = "synthetic-pep-secret"
INTROSPECTION_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token/introspect"
JWKS_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/certs"
KID = "pep3-key"
NOW = 1_800_000_000
REG_TOKEN = "synthetic-registration-token"
DROP = object()

VALID_ENV = {
    "KEYCLOAK_ISSUER": ISSUER,
    "KEYCLOAK_INTERNAL_URL": "http://keycloak:8080",
    "KEYCLOAK_REALM": "ztx",
    "PEP_CLIENT_ID": PEP_CLIENT,
    "PEP_CLIENT_SECRET": PEP_SECRET,
    "LAB_DEVICE_CLIENT_ID": "ztx-lab-device",
    "LAB_DEVICE_CLIENT_SECRET": "synthetic-lab-secret",
    "WEB_CLIENT_ID": "ztx-web",
    "WEB_REDIRECT_URI": "http://127.0.0.1:8090/callback",
    "LAB_DEVICE_REGISTRY": json.dumps([{
        "device_id": "lab-host-01",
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


class Introspection:
    def __init__(self):
        self.requests = []
        self.active = True
        self.error = None

    def handle(self, request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return httpx.Response(200, json={"active": self.active, "preferred_username": "other"})


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def env(monkeypatch, key):
    clock = Mock(return_value=NOW)
    monkeypatch.setattr(
        security_tokens, "time", SimpleNamespace(time=clock, monotonic=time.monotonic)
    )
    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    entry.update({"kid": KID, "alg": "RS256", "use": "sig"})

    def fake_fetch(self):
        assert self.uri == JWKS_URL
        self._last_successful_fetch = time.monotonic()
        return {"keys": [entry]}

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)

    introspection = Introspection()
    identity = httpx.AsyncClient(transport=httpx.MockTransport(introspection.handle))

    def forbidden(request):
        raise AssertionError("policy and upstream clients must not be used")

    policy = httpx.AsyncClient(transport=httpx.MockTransport(forbidden))
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(forbidden))

    runtime = Runtime(
        settings=load_settings(VALID_ENV),
        jwks_client=build_jwks_client(
            JWKS_URL, timeout_seconds=2, lifespan_seconds=300, cooldown_seconds=30
        ),
        identity_http=identity,
        policy_http=policy,
        upstream_http=upstream,
        device_registry=parse_device_registry(VALID_ENV["LAB_DEVICE_REGISTRY"]),
        login_transactions=LoginTransactionStore(clock=clock),
        sessions=SessionStore(clock=clock),
    )
    test_env = SimpleNamespace(
        runtime=runtime, clock=clock, introspection=introspection,
        identity=identity, policy=policy, upstream=upstream, key=key,
    )

    async def close():
        for client in (identity, policy, upstream):
            await client.aclose()

    try:
        yield test_env
    finally:
        asyncio.run(close())


def access_token(key, **overrides):
    payload = {
        "iss": ISSUER, "sub": "alice-id", "aud": PEP_CLIENT,
        "exp": NOW + 300, "iat": NOW, "preferred_username": "alice",
        "realm_access": {"roles": ["service_a_user"]}, "device_trusted": True,
    }
    payload.update(overrides)
    payload = {k: v for k, v in payload.items() if v is not DROP}
    return jwt.encode(payload, key, algorithm="RS256", headers={"kid": KID})


def make_request(*, method="GET", headers=(), query=b""):
    receive = AsyncMock(side_effect=AssertionError("unexpected request body read"))
    scope = {
        "type": "http", "method": method, "path": "/a/records", "scheme": "http",
        "query_string": query, "server": ("localhost", 8000),
        "headers": [(name.lower().encode(), value.encode()) for name, value in headers],
    }
    return Request(scope, receive)


def bearer(token):
    return [("Authorization", f"Bearer {token}")]


def cookie(value):
    return [("Cookie", f"{SESSION_COOKIE}={value}")]


def new_session(env, token=None):
    token = access_token(env.key) if token is None else token
    start = env.runtime.sessions.create(access_token=token, expires_at=env.clock() + 300)
    return start, token


def authenticate(env, request):
    return asyncio.run(authenticate_request(request, runtime=env.runtime))


def verify_bearer(env, token=None):
    request = make_request(headers=bearer(access_token(env.key) if token is None else token))
    return authenticate(env, request)


def expect_failure(env, request, status, stage, reason, username=None):
    with pytest.raises(AuthenticationFailure) as excinfo:
        authenticate(env, request)
    failure = excinfo.value
    actual = failure.status, failure.stage, failure.reason, failure.username
    assert actual == (status, stage, reason, username)
    if username is None:
        assert not env.introspection.requests
    else:
        assert len(env.introspection.requests) == 1
    return failure


MISSING = (401, "token", "missing token")
CSRF_FAILED = (400, "token", "csrf validation failed")


def test_valid_bearer_returns_verified_claims(env):
    claims = verify_bearer(env)
    assert claims["preferred_username"] == "alice"
    assert len(env.introspection.requests) == 1


def test_valid_cookie_returns_verified_claims(env):
    start, _ = new_session(env)
    request = make_request(headers=cookie(start.session_id))
    assert authenticate(env, request)["preferred_username"] == "alice"


def test_no_credential_is_missing_token(env):
    request = make_request()
    expect_failure(env, request, *MISSING)


@pytest.mark.parametrize("value", ["unknown-session", ""])
def test_unusable_session_is_missing_token(env, value):
    expect_failure(env, make_request(headers=cookie(value)), *MISSING)


def test_expired_session_is_missing_token(env):
    start, _ = new_session(env)
    env.clock.return_value += 300
    expect_failure(env, make_request(headers=cookie(start.session_id)), *MISSING)


@pytest.mark.parametrize("session_state", ["valid", "invalid", "duplicate"])
def test_bearer_precedence_never_resolves_the_session(env, monkeypatch, session_state):
    start, _ = new_session(env)
    resolve = Mock(wraps=env.runtime.sessions.resolve)
    monkeypatch.setattr(env.runtime.sessions, "resolve", resolve)
    headers = bearer(access_token(env.key))
    if session_state == "valid":
        headers += cookie(start.session_id)
    elif session_state == "invalid":
        headers += cookie("unknown-session")
    else:
        headers += [("Cookie", f"{SESSION_COOKIE}=a; {SESSION_COOKIE}=b")]
    request = make_request(method="POST", headers=headers)
    assert authenticate(env, request)["preferred_username"] == "alice"
    resolve.assert_not_called()


@pytest.mark.parametrize(
    "authorization",
    [
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "Bearer   ",
        "Bearer abc,def",
        "Bearer abc def",
        "Bearer\tabc",
        "",
    ],
)
def test_malformed_bearer_never_falls_back_to_a_valid_cookie(env, authorization):
    start, _ = new_session(env)
    request = make_request(
        headers=[("Authorization", authorization)] + cookie(start.session_id)
    )
    expect_failure(env, request, *MISSING)


def test_duplicate_authorization_headers_are_missing_token(env):
    token = access_token(env.key)
    expect_failure(env, make_request(headers=bearer(token) + bearer(token)), *MISSING)


def test_expired_bearer_does_not_fall_back(env):
    start, _ = new_session(env)
    expired = access_token(env.key, exp=NOW - 3600)
    request = make_request(headers=bearer(expired) + cookie(start.session_id))
    expect_failure(env, request, 401, "token", "token expired")


def test_inactive_bearer_does_not_fall_back(env):
    start, _ = new_session(env, access_token(env.key, sub="bob-id", preferred_username="bob"))
    env.introspection.active = False
    request = make_request(headers=bearer(access_token(env.key)) + cookie(start.session_id))
    expect_failure(env, request, 401, "revocation", "session not active", "alice")


def test_unavailable_identity_with_valid_cookie_does_not_fall_back(env):
    start, _ = new_session(env, access_token(env.key, sub="bob-id", preferred_username="bob"))
    env.introspection.error = httpx.ConnectError("refused")
    request = make_request(headers=bearer(access_token(env.key)) + cookie(start.session_id))
    expect_failure(env, request, 503, "unavailable", "identity service unavailable", "alice")


def test_query_string_credentials_are_ignored(env):
    token = access_token(env.key)
    request = make_request(query=f"access_token={token}&token={token}".encode())
    expect_failure(env, request, *MISSING)


def test_spoofed_identity_headers_are_ignored(env):
    request = make_request(headers=[
        ("X-User", "mallory"), ("X-Roles", "admin"),
        ("X-Device-Trusted", "true"), ("X-Forwarded-User", "mallory"),
    ])
    expect_failure(env, request, *MISSING)


def test_existing_selector_is_reused_with_the_full_header_list(env, monkeypatch):
    spy = Mock(wraps=authentication.select_credential)
    monkeypatch.setattr(authentication, "select_credential", spy)
    token = access_token(env.key)
    verify_bearer(env, token)
    spy.assert_called_once_with([f"Bearer {token}"], None)


def test_no_second_bearer_parser_is_implemented():
    assert not hasattr(authentication, "re")
    assert not hasattr(authentication, "_bearer_token")


def test_selector_mechanisms_are_the_existing_constants(env, monkeypatch):
    seen = []
    real = authentication.select_credential

    def spy(authorization, session_cookie):
        choice = real(authorization, session_cookie)
        seen.append(choice.mechanism)
        return choice

    monkeypatch.setattr(authentication, "select_credential", spy)
    start, _ = new_session(env)
    verify_bearer(env)
    authenticate(env, make_request(headers=cookie(start.session_id)))
    assert seen == [BEARER, SESSION]


@pytest.mark.parametrize(
    "headers",
    [
        [("Cookie", f"{SESSION_COOKIE}=a; {SESSION_COOKIE}=b")],
        [("Cookie", f"{SESSION_COOKIE}=a"), ("Cookie", f"{SESSION_COOKIE}=b")],
        [("Cookie", f"{SESSION_COOKIE}=a; {SESSION_COOKIE}=a")],
    ],
)
def test_duplicate_session_cookies_are_missing_token(env, headers):
    expect_failure(env, make_request(headers=headers), *MISSING)


def test_unrelated_cookies_do_not_interfere(env):
    start, _ = new_session(env)
    request = make_request(headers=[
        ("Cookie", f"theme=dark; {SESSION_COOKIE}={start.session_id}; other=1"),
        ("Cookie", "more=2"),
    ])
    assert authenticate(env, request)["preferred_username"] == "alice"


def test_duplicate_session_cookies_do_not_override_bearer(env):
    request = make_request(
        headers=bearer(access_token(env.key))
        + [("Cookie", f"{SESSION_COOKIE}=a; {SESSION_COOKIE}=b")]
    )
    assert authenticate(env, request)["preferred_username"] == "alice"


def test_padded_session_identifier_is_not_normalised(env):
    start, _ = new_session(env)
    request = make_request(headers=[("Cookie", f"{SESSION_COOKIE}={start.session_id} ")])
    expect_failure(env, request, *MISSING)


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_cookie_safe_methods_need_no_csrf(env, method):
    start, _ = new_session(env)
    request = make_request(method=method, headers=cookie(start.session_id))
    assert authenticate(env, request)["preferred_username"] == "alice"


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_cookie_state_changing_methods_accept_valid_csrf(env, method):
    start, _ = new_session(env)
    request = make_request(method=method, headers=cookie(start.session_id) + [
        ("X-CSRF-Token", start.csrf_token),
    ])
    assert authenticate(env, request)["preferred_username"] == "alice"


@pytest.mark.parametrize("supplied", ["missing", "empty", "blank", "wrong", "duplicate", "foreign"])
def test_csrf_failures_are_classified_and_preserve_the_session(env, supplied):
    start, _ = new_session(env)
    other, _ = new_session(env, access_token(env.key, sub="bob-id"))
    values = {
        "missing": [], "empty": [""], "blank": ["   "], "wrong": ["wrong-token"],
        "duplicate": [start.csrf_token] * 2, "foreign": [other.csrf_token],
    }
    headers = cookie(start.session_id) + [("X-CSRF-Token", v) for v in values[supplied]]
    request = make_request(method="POST", headers=headers)
    expect_failure(env, request, *CSRF_FAILED)
    assert not env.introspection.requests
    assert env.runtime.sessions.resolve(start.session_id).csrf_token == start.csrf_token


@pytest.mark.parametrize("with_cookie", [False, True])
def test_bearer_never_requires_csrf(env, with_cookie):
    headers = bearer(access_token(env.key))
    if with_cookie:
        start, _ = new_session(env)
        headers += cookie(start.session_id)
    request = make_request(method="POST", headers=headers)
    assert authenticate(env, request)["preferred_username"] == "alice"


def test_verification_receives_the_configured_arguments(env, monkeypatch):
    spy = Mock(wraps=authentication.verify_access_token)
    monkeypatch.setattr(authentication, "verify_access_token", spy)
    token = access_token(env.key)
    verify_bearer(env, token)
    args, kwargs = spy.call_args
    assert args == (token,)
    assert kwargs["jwks_client"] is env.runtime.jwks_client
    assert kwargs["issuer"] == ISSUER
    assert kwargs["audience"] == PEP_CLIENT
    assert kwargs["leeway_seconds"] == 30


def test_verification_runs_off_the_event_loop(env, monkeypatch):
    main_thread = threading.get_ident()
    threads = []
    real = authentication.verify_access_token

    def spy(token, **kwargs):
        threads.append(threading.get_ident())
        return real(token, **kwargs)

    monkeypatch.setattr(authentication, "verify_access_token", spy)
    verify_bearer(env)
    assert threads and threads[0] != main_thread


@pytest.mark.parametrize(
    "overrides,status,stage,reason",
    [
        ({"aud": "account"}, 401, "token", "invalid token"),
        ({"iss": "http://evil/realms/ztx"}, 401, "token", "invalid token"),
        ({"preferred_username": DROP}, 401, "token", "invalid token"),
        ({"exp": NOW - 3600}, 401, "token", "token expired"),
    ],
)
def test_verification_failures_stop_introspection(env, overrides, status, stage, reason):
    request = make_request(headers=bearer(access_token(env.key, **overrides)))
    expect_failure(env, request, status, stage, reason)


def test_jwks_unavailable_has_no_verified_username(env, monkeypatch):
    outage = Mock(side_effect=IdentityUnavailable())
    monkeypatch.setattr(env.runtime.jwks_client, "resolve_signing_key", outage)
    request = make_request(headers=bearer(access_token(env.key)))
    expect_failure(env, request, 503, "unavailable", "identity service unavailable")


def test_unverified_payload_username_is_never_used(env):
    forged = jwt.encode(
        {"preferred_username": "mallory", "aud": PEP_CLIENT, "iss": ISSUER,
         "sub": "x", "exp": NOW + 300, "iat": NOW},
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        algorithm="RS256", headers={"kid": KID},
    )
    request = make_request(headers=bearer(forged))
    failure = expect_failure(env, request, 401, "token", "invalid token")
    assert failure.username is None


def test_introspection_receives_the_configured_arguments(env):
    token = access_token(env.key)
    verify_bearer(env, token)
    request = env.introspection.requests[0]
    assert request.method == "POST"
    assert str(request.url) == INTROSPECTION_URL
    assert request.headers["content-type"] == "application/x-www-form-urlencoded"
    assert set(request.extensions["timeout"].values()) == {2.0}
    scheme, encoded = request.headers["authorization"].split()
    assert scheme == "Basic"
    assert base64.b64decode(encoded) == f"{PEP_CLIENT}:{PEP_SECRET}".encode()
    assert parse_qs(request.content.decode()) == {"token": [token]}


def test_introspection_uses_the_identity_client(env):
    assert env.identity is env.runtime.identity_http
    assert env.policy is not env.identity
    assert env.upstream is not env.identity
    verify_bearer(env)
    assert len(env.introspection.requests) == 1


def test_every_request_is_introspected_without_caching(env):
    token = access_token(env.key)
    for _ in range(3):
        verify_bearer(env, token)
    assert len(env.introspection.requests) == 3


def test_inactive_session_preserves_the_verified_username(env):
    env.introspection.active = False
    request = make_request(headers=bearer(access_token(env.key)))
    expect_failure(env, request, 401, "revocation", "session not active", "alice")


@pytest.mark.parametrize(
    "error", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow")]
)
def test_introspection_unavailable_preserves_the_verified_username(env, error):
    env.introspection.error = error
    request = make_request(headers=bearer(access_token(env.key)))
    expect_failure(env, request, 503, "unavailable", "identity service unavailable", "alice")


def test_introspection_does_not_replace_verified_claims(env):
    token = access_token(env.key)
    claims = verify_bearer(env, token)
    assert claims["preferred_username"] == "alice"
    assert claims["sub"] == "alice-id"


def test_cookie_authentication_uses_the_stored_token(env):
    start, token = new_session(env)
    request = make_request(headers=cookie(start.session_id))
    authenticate(env, request)
    assert parse_qs(env.introspection.requests[0].content.decode()) == {"token": [token]}


@pytest.fixture
def order(env, monkeypatch):
    calls = Mock()
    for obj, name in (
        (env.runtime.sessions, "resolve"),
        (authentication, "validate_csrf"),
        (authentication, "verify_access_token"),
        (authentication, "check_active"),
    ):
        spy = AsyncMock if name == "check_active" else Mock
        wrapped = spy(wraps=getattr(obj, name))
        calls.attach_mock(wrapped, name)
        monkeypatch.setattr(obj, name, wrapped)
    return calls


def test_bearer_order_is_verify_then_introspect(env, order):
    verify_bearer(env)
    assert [call[0] for call in order.mock_calls] == ["verify_access_token", "check_active"]


def test_cookie_order_is_resolve_csrf_verify_introspect(env, order):
    start, _ = new_session(env)
    headers = cookie(start.session_id) + [("X-CSRF-Token", start.csrf_token)]
    authenticate(env, make_request(method="POST", headers=headers))
    assert [call[0] for call in order.mock_calls] == [
        "resolve", "validate_csrf", "verify_access_token", "check_active",
    ]


def test_csrf_failure_precedes_verification(env, monkeypatch):
    verify = Mock(side_effect=AssertionError("must not verify after CSRF failure"))
    monkeypatch.setattr(authentication, "verify_access_token", verify)
    start, _ = new_session(env)
    request = make_request(method="POST", headers=cookie(start.session_id))
    expect_failure(env, request, *CSRF_FAILED)
    verify.assert_not_called()


def test_verification_failure_precedes_introspection(env, monkeypatch):
    introspect = Mock(side_effect=AssertionError("must not introspect"))
    monkeypatch.setattr(authentication, "check_active", introspect)
    request = make_request(headers=bearer(access_token(env.key, aud="account")))
    expect_failure(env, request, 401, "token", "invalid token")
    introspect.assert_not_called()


FAILURE_TRIPLES = [
    (401, "token", "missing token", None),
    (401, "token", "invalid token", None),
    (401, "token", "token expired", None),
    (400, "token", "csrf validation failed", None),
    (401, "revocation", "session not active", "alice"),
    (503, "unavailable", "identity service unavailable", "alice"),
]


@pytest.mark.parametrize("status,stage,reason,username", FAILURE_TRIPLES)
def test_failure_metadata_builds_a_valid_audit_record(status, stage, reason, username):
    failure = AuthenticationFailure(status, stage, reason, username)
    record = build_audit_record(
        request_id="a" * 32, username=failure.username, resource=None, action=None,
        verdict="DENY", stage=failure.stage, reason=failure.reason, latency_ms=1,
    )
    validate_record(record)
    assert set(record) == {
        "ts", "request_id", "username", "resource", "action",
        "verdict", "stage", "reason", "latency_ms",
    }


def test_real_failure_feeds_the_audit_record(env):
    env.introspection.active = False
    request = make_request(headers=bearer(access_token(env.key)))
    failure = expect_failure(env, request, 401, "revocation", "session not active", "alice")
    validate_record(build_audit_record(
        request_id="b" * 32, username=failure.username, resource=None, action=None,
        verdict="DENY", stage=failure.stage, reason=failure.reason, latency_ms=0,
    ))


def test_component_writes_no_audit_record(env, monkeypatch):
    import app.api.audit_gate as gate
    import app.audit.writer as writer

    forbidden = Mock(side_effect=AssertionError("authentication must not write audit"))
    for module, name in [
        (gate, "write_audit"), (gate, "record_terminal_audit"), (writer, "write_audit"),
    ]:
        monkeypatch.setattr(module, name, forbidden)
    verify_bearer(env)
    forbidden.assert_not_called()


def test_component_generates_no_request_id(env, monkeypatch):
    from app.api import context

    forbidden = Mock(side_effect=AssertionError("the orchestrator owns the request ID"))
    monkeypatch.setattr(context, "new_request_id", forbidden)
    verify_bearer(env)
    forbidden.assert_not_called()


def test_failure_carrier_is_immutable(env):
    failure = expect_failure(env, make_request(), *MISSING)
    with pytest.raises(dataclasses.FrozenInstanceError):
        failure.status = 200
    with pytest.raises(dataclasses.FrozenInstanceError):
        failure.username = "mallory"


def test_failure_message_is_static(env):
    failure = expect_failure(env, make_request(), *MISSING)
    assert str(failure) == "token: missing token"
    assert failure.args == ("token: missing token",)


def test_no_sensitive_value_appears_in_the_traceback(env):
    token = access_token(env.key, aud="account")
    start, _ = new_session(env)
    request = make_request(headers=bearer(token) + cookie(start.session_id))
    with pytest.raises(AuthenticationFailure) as excinfo:
        authenticate(env, request)
    exc = excinfo.value
    rendered = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    rendered += f"{exc!r} {exc.args}"
    for secret in (token, start.session_id, start.csrf_token, PEP_SECRET):
        assert secret not in rendered
    assert exc.__cause__ is None and exc.__suppress_context__ is True


def test_request_body_is_never_consumed(env):
    start, _ = new_session(env)
    request = make_request(method="POST", headers=cookie(start.session_id) + [
        ("X-CSRF-Token", start.csrf_token),
    ])
    authenticate(env, request)
    request.receive.assert_not_called()


def test_request_is_not_modified(env):
    request = make_request(method="POST", headers=bearer(access_token(env.key)), query=b"a=1")
    before = (request.method, request.url.path, request.url.query, list(request.headers.raw))
    authenticate(env, request)
    assert (request.method, request.url.path, request.url.query, list(request.headers.raw)) == before


def test_cancellation_propagates(env, monkeypatch):
    async def scenario():
        started = asyncio.Event()

        async def blocking(*args, **kwargs):
            started.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(authentication, "check_active", blocking)
        request = make_request(headers=bearer(access_token(env.key)))
        task = asyncio.create_task(authenticate_request(request, runtime=env.runtime))
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=5)

    asyncio.run(scenario())


def test_unexpected_programming_errors_stay_visible(env, monkeypatch):
    monkeypatch.setattr(authentication, "verify_access_token", Mock(side_effect=RuntimeError("defect")))
    request = make_request(headers=bearer(access_token(env.key)))
    with pytest.raises(RuntimeError, match="defect"):
        authenticate(env, request)


def test_application_resources_remain_open(env):
    verify_bearer(env)
    for client in (env.identity, env.policy, env.upstream):
        assert not client.is_closed


def test_no_opa_forwarding_or_database_boundary(env, monkeypatch):
    import app.api.forwarding as forwarding
    import app.pa as pa
    import app.policy as policy

    forbidden = Mock(side_effect=AssertionError("out of scope for PEP-3"))
    for module, name in [
        (pa, "request_access"), (policy, "query_opa"), (forwarding, "forward_request"),
    ]:
        monkeypatch.setattr(module, name, forbidden)
    verify_bearer(env)
    forbidden.assert_not_called()


def test_concurrent_requests_do_not_share_credentials(env, monkeypatch):
    barrier = threading.Barrier(2, timeout=5)
    verify = authentication.verify_access_token

    def together(*args, **kwargs):
        barrier.wait()
        return verify(*args, **kwargs)

    monkeypatch.setattr(authentication, "verify_access_token", together)
    alice_token = access_token(env.key)
    bob, bob_token = new_session(env, access_token(env.key, sub="bob-id", preferred_username="bob"))

    async def attempt(headers):
        claims = await authenticate_request(make_request(headers=headers), runtime=env.runtime)
        return claims["preferred_username"]

    async def scenario():
        return await asyncio.gather(attempt(bearer(alice_token)), attempt(cookie(bob.session_id)))

    assert asyncio.run(scenario()) == ["alice", "bob"]
    sent = [parse_qs(r.content.decode())["token"][0] for r in env.introspection.requests]
    assert sorted(sent) == sorted([alice_token, bob_token])


def test_session_state_does_not_leak_between_users(env):
    alice, _ = new_session(env, access_token(env.key))
    bob, _ = new_session(env, access_token(env.key, sub="bob-id", preferred_username="bob"))
    request = make_request(headers=cookie(alice.session_id))
    assert authenticate(env, request)["preferred_username"] == "alice"
    request = make_request(headers=cookie(bob.session_id))
    assert authenticate(env, request)["preferred_username"] == "bob"


@pytest.mark.parametrize("separate", [False, True])
def test_duplicate_valid_cookie_never_resolves(env, separate, order):
    start, _ = new_session(env)
    pair = f"{SESSION_COOKIE}={start.session_id}"
    headers = [("Cookie", pair)] * 2 if separate else [("Cookie", f"{pair}; {pair}")]
    expect_failure(env, make_request(headers=headers), *MISSING)
    assert not order.mock_calls


def test_invalid_jwt_never_falls_back_to_cookie(env, order):
    start, _ = new_session(env)
    headers = bearer(access_token(env.key, aud="wrong")) + cookie(start.session_id)
    expect_failure(env, make_request(headers=headers), 401, "token", "invalid token")
    order.resolve.assert_not_called()
    order.check_active.assert_not_called()


def test_failure_survives_context_manager_without_exposing_username(env):
    @contextmanager
    def boundary():
        yield

    env.introspection.active = False
    with pytest.raises(AuthenticationFailure) as caught, boundary():
        verify_bearer(env)
    assert caught.value.username == "alice"
    assert "alice" not in repr(caught.value)
