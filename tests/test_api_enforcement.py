"""Protected request decisions and terminal audit ordering."""

import asyncio
import dataclasses
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from inspect import iscoroutinefunction
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.responses import JSONResponse
from jwt import PyJWKClient
from starlette.requests import Request

from app.api import context, enforcement
from app.api.enforcement import EnforcementResult, enforce_request
from app.api.forwarding import UPSTREAMS
from app.api.main import Runtime
from app.audit.errors import CONFIRMED_ROLLBACK, INDETERMINATE, AuditWriteError
from app.audit.validation import validate_record
from app.auth import LoginTransactionStore, SessionStore, parse_device_registry
from app.auth.login import SESSION_COOKIE
from app.core import load_settings
from app.pa import EnforcementDirective
from app.security import tokens as security_tokens
from app.security.errors import IdentityUnavailable
from app.security.tokens import build_jwks_client

ISSUER = "http://localhost:8080/realms/ztx"
PEP_CLIENT = "ztx-pep"
PEP_SECRET = "synthetic-pep-secret"
JWKS_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/certs"
DECISION_URL = "http://opa:8181/v1/data/ztx/authz/decision"
KID = "pep4-key"
NOW = 1_800_000_000
REG_TOKEN = "synthetic-registration-token"
DROP = object()

GRANTED = "granted by role permission"
UNTRUSTED = "untrusted device"
WINDOW = "outside access window"
DEFAULT_DENY = "no rule grants this action (deny by default)"
ENGINE_DOWN = "policy engine unavailable"
EVAL_ERROR = "policy evaluation error"
UNKNOWN_MAPPING = "unknown resource or method"
AUDIT_DOWN = "audit storage unavailable"

ALLOW_BODY = {"result": {"allow": True, "reason": GRANTED}}
REQUEST_ID_SHAPE = re.compile(r"[0-9a-f]{32}")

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


class Endpoint:
    """In-memory HTTP endpoint with adjustable simulated latency."""

    def __init__(self, clock, delay, body):
        self.clock, self.delay, self.body = clock, delay, body
        self.status = 200
        self.raw = self.error = None
        self.requests = []

    def __call__(self, request):
        self.clock.now += self.delay
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        if self.raw is not None:
            return httpx.Response(self.status, content=self.raw)
        return httpx.Response(self.status, json=self.body)


class Writer:
    """Stands in for the database writer; advances the clock after latency."""

    def __init__(self, mono):
        self.mono = mono
        self.records = []
        self.error = None

    def __call__(self, record_fields):
        self.mono.now += 5.0
        self.records.append(dict(record_fields))
        validate_record(record_fields)
        if self.error is not None:
            raise self.error
        return 1


def deny_body(reason):
    return {"result": {"allow": False, "reason": reason}}


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def env(monkeypatch, key):
    wall = Mock(return_value=NOW)
    mono = SimpleNamespace(now=100.0)
    clock = SimpleNamespace(monotonic=lambda: mono.now)
    monkeypatch.setattr(
        security_tokens, "time", SimpleNamespace(time=wall, monotonic=time.monotonic)
    )
    monkeypatch.setattr(enforcement, "time", clock)
    monkeypatch.setattr(context, "time", clock)

    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    entry.update({"kid": KID, "alg": "RS256", "use": "sig"})

    def fake_fetch(self):
        self._last_successful_fetch = time.monotonic()
        return {"keys": [entry]}

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)

    identity = Endpoint(mono, 0.125, {"active": True})
    opa = Endpoint(mono, 0.125, ALLOW_BODY)

    def client(handler):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    def forbidden(request):
        raise AssertionError("upstream client must not be used by PEP-4")

    runtime = Runtime(
        settings=load_settings(VALID_ENV),
        jwks_client=build_jwks_client(
            JWKS_URL, timeout_seconds=2, lifespan_seconds=300, cooldown_seconds=30
        ),
        identity_http=client(identity),
        policy_http=client(opa),
        upstream_http=client(forbidden),
        device_registry=parse_device_registry(VALID_ENV["LAB_DEVICE_REGISTRY"]),
        login_transactions=LoginTransactionStore(clock=wall),
        sessions=SessionStore(clock=wall),
    )

    writer = Writer(mono)
    fallbacks = []
    monkeypatch.setattr("app.api.audit_gate.write_audit", writer)
    monkeypatch.setattr(
        "app.api.audit_gate.log_audit_fallback", lambda **kw: fallbacks.append(kw)
    )

    hours = []

    def observe_hour():
        hours.append(context.current_hour())
        return hours[-1]

    monkeypatch.setattr(enforcement, "current_hour", observe_hour)

    clients = (runtime.identity_http, runtime.policy_http, runtime.upstream_http)
    yield SimpleNamespace(
        runtime=runtime, mono=mono, identity=identity, opa=opa,
        writer=writer, fallbacks=fallbacks, hours=hours, key=key, clients=clients,
    )

    async def close():
        for http in clients:
            await http.aclose()

    asyncio.run(close())


def token(env, **overrides):
    payload = {
        "iss": ISSUER, "sub": "alice-id", "aud": PEP_CLIENT,
        "exp": NOW + 300, "iat": NOW, "preferred_username": "alice",
        "realm_access": {"roles": ["service_a_user"]}, "device_trusted": True,
    }
    payload.update(overrides)
    payload = {k: v for k, v in payload.items() if v is not DROP}
    return jwt.encode(payload, env.key, algorithm="RS256", headers={"kid": KID})


def make_request(*, method="GET", headers=(), query=b""):
    receive = AsyncMock(side_effect=AssertionError("PEP-4 must not read the body"))
    scope = {
        "type": "http", "method": method, "path": "/a/records", "scheme": "http",
        "query_string": query, "server": ("localhost", 8000),
        "headers": [(name.lower().encode(), value.encode()) for name, value in headers],
    }
    return Request(scope, receive)


def bearer(value):
    return [("Authorization", f"Bearer {value}")]


def cookie(value):
    return [("Cookie", f"{SESSION_COOKIE}={value}")]


def new_session(env, access=None):
    return env.runtime.sessions.create(access_token=access or token(env), expires_at=NOW + 300)


def run(env, request, *, service="a"):
    return asyncio.run(enforce_request(request, service=service, runtime=env.runtime))


def run_bearer(env, *, service="a", method="GET", **overrides):
    request = make_request(method=method, headers=bearer(token(env, **overrides)))
    return run(env, request, service=service)


def opa_input(env):
    [request] = env.opa.requests
    return json.loads(request.content)["input"]


def record_of(env):
    [record] = env.writer.records
    return record


def assert_denied(result, status, reason):
    assert result.upstream is None
    assert isinstance(result.response, JSONResponse)
    assert result.response.status_code == status
    assert result.response.headers["X-Request-ID"] == result.request_id
    assert json.loads(result.response.body) == {
        "verdict": "DENY", "reason": reason, "request_id": result.request_id,
    }


@pytest.fixture
def spies(env, monkeypatch):
    """Observe the call order while running the real functions."""
    calls = Mock()
    for name in (
        "new_request_id", "authenticate_request", "map_request", "current_hour",
        "build_trusted_input", "request_access", "elapsed_ms", "build_audit_record",
        "record_terminal_audit", "deny_response",
    ):
        target = getattr(enforcement, name)
        kind = AsyncMock if iscoroutinefunction(target) else Mock
        spy = kind(wraps=target)
        calls.attach_mock(spy, name)
        monkeypatch.setattr(enforcement, name, spy)
    return calls


# request metadata
def test_request_id_is_generated_once_and_shared(env, spies):
    result = run_bearer(env)
    assert spies.new_request_id.call_count == 1
    assert REQUEST_ID_SHAPE.fullmatch(result.request_id)
    assert record_of(env)["request_id"] == result.request_id


def test_client_supplied_request_id_is_ignored(env):
    request = make_request(headers=bearer(token(env)) + [("X-Request-ID", "f" * 32)])
    result = run(env, request)
    assert result.request_id != "f" * 32
    assert record_of(env)["request_id"] == result.request_id


def test_denial_response_carries_the_same_request_id(env):
    env.opa.body = deny_body(UNTRUSTED)
    result = run_bearer(env)
    assert_denied(result, 403, UNTRUSTED)
    assert record_of(env)["request_id"] == result.request_id


def test_latency_includes_authentication_and_policy_not_the_audit_write(env):
    run_bearer(env)
    assert record_of(env)["latency_ms"] == 250
    assert env.mono.now == pytest.approx(105.25)


def test_latency_is_zero_when_no_work_advances_the_clock(env):
    env.identity.delay = env.opa.delay = 0
    run_bearer(env)
    assert record_of(env)["latency_ms"] == 0


def test_timer_starts_before_authentication(env, spies, monkeypatch):
    timer = Mock(return_value=env.mono.now)
    spies.attach_mock(timer, "start")
    monkeypatch.setattr(enforcement, "time", SimpleNamespace(monotonic=timer))
    run_bearer(env)
    names = [call[0] for call in spies.mock_calls]
    assert names.index("start") < names.index("authenticate_request")
    assert names.index("new_request_id") < names.index("authenticate_request")
    assert names.index("elapsed_ms") == len(names) - 3


# authentication failures
AUTH_CASES = [
    pytest.param("missing", 401, "token", "missing token", None, id="missing"),
    pytest.param("invalid", 401, "token", "invalid token", None, id="invalid"),
    pytest.param("expired", 401, "token", "token expired", None, id="expired"),
    pytest.param("csrf", 400, "token", "csrf validation failed", None, id="csrf"),
    pytest.param("inactive", 401, "revocation", "session not active", "alice", id="inactive"),
    pytest.param("jwks", 503, "unavailable", "identity service unavailable", None, id="jwks"),
    pytest.param("introspect", 503, "unavailable", "identity service unavailable", "alice", id="introspect"),
]


@pytest.mark.parametrize("mode,status,stage,reason,username", AUTH_CASES)
def test_authentication_failures_reach_one_audit(
    env, spies, monkeypatch, mode, status, stage, reason, username
):
    headers = bearer(token(env))
    if mode == "missing":
        headers = []
    elif mode == "invalid":
        headers = bearer(token(env, aud="account"))
    elif mode == "expired":
        headers = bearer(token(env, exp=NOW - 3600))
    elif mode == "csrf":
        start = new_session(env)
        headers = cookie(start.session_id)
    elif mode == "inactive":
        env.identity.body = {"active": False}
    elif mode == "jwks":
        monkeypatch.setattr(
            env.runtime.jwks_client, "resolve_signing_key",
            Mock(side_effect=IdentityUnavailable()),
        )
    else:
        env.identity.error = httpx.ConnectError("refused")

    request = make_request(method="POST" if mode == "csrf" else "GET", headers=headers)
    result = run(env, request)

    assert_denied(result, status, reason)
    record = record_of(env)
    assert (record["stage"], record["reason"], record["verdict"]) == (stage, reason, "DENY")
    assert record["username"] == username
    assert record["resource"] is None and record["action"] is None
    spies.map_request.assert_not_called()
    spies.build_trusted_input.assert_not_called()
    spies.request_access.assert_not_called()
    assert env.opa.requests == []
    spies.record_terminal_audit.assert_awaited_once()


# mapping
@pytest.mark.parametrize(
    "service,method,resource,action",
    [
        ("a", "GET", "service-a", "read"),
        ("a", "POST", "service-a", "write"),
        ("b", "HEAD", "service-b", "read"),
        ("b", "DELETE", "service-b", "write"),
    ],
)
def test_valid_mapping_reaches_opa(env, service, method, resource, action):
    result = run_bearer(env, method=method, service=service)
    assert result.upstream == resource
    payload = opa_input(env)
    assert (payload["resource"], payload["action"]) == (resource, action)
    record = record_of(env)
    assert (record["resource"], record["action"], record["verdict"]) == (resource, action, "ALLOW")


@pytest.mark.parametrize(
    "service,method,resource,action",
    [
        ("x", "GET", None, "read"),
        ("a", "TRACE", "service-a", None),
        ("x", "CONNECT", None, None),
    ],
)
def test_unknown_mapping_skips_policy(env, spies, service, method, resource, action):
    result = run_bearer(env, method=method, service=service)
    assert_denied(result, 403, UNKNOWN_MAPPING)
    record = record_of(env)
    assert (record["resource"], record["action"]) == (resource, action)
    assert record["username"] == "alice"
    assert record["stage"] == "policy"
    spies.build_trusted_input.assert_not_called()
    spies.request_access.assert_not_called()
    assert env.opa.requests == []


# trusted context
def test_verified_claims_build_the_trusted_input(env):
    run_bearer(env)
    assert opa_input(env) == {
        "subject": {"user": "alice", "roles": ["service_a_user"]},
        "resource": "service-a", "action": "read",
        "context": {"device_trusted": True, "hour": env.hours[0]},
    }
    assert len(env.hours) == 1


def test_session_post_with_valid_csrf_reaches_policy(env):
    start = new_session(env)
    headers = cookie(start.session_id) + [("X-CSRF-Token", start.csrf_token)]
    result = run(env, make_request(method="POST", headers=headers))
    assert result.upstream == "service-a"
    assert opa_input(env)["action"] == "write"
    assert record_of(env)["username"] == "alice"


def test_current_hour_is_asia_kolkata():
    moment = datetime(2026, 12, 28, 4, 30, tzinfo=timezone.utc)
    assert context.current_hour(moment) == 10


def test_missing_roles_produce_an_empty_list(env):
    run_bearer(env, realm_access=DROP)
    assert opa_input(env)["subject"]["roles"] == []


def test_device_trust_comes_from_the_boolean_claim(env):
    env.opa.body = deny_body(UNTRUSTED)
    run_bearer(env, device_trusted="true")
    assert opa_input(env)["context"]["device_trusted"] is False


@pytest.mark.parametrize("realm_access", ["text", 42, ["list"], {"roles": [1]}])
def test_malformed_roles_are_invalid_token(env, spies, realm_access):
    result = run_bearer(env, realm_access=realm_access)
    assert_denied(result, 401, "invalid token")
    record = record_of(env)
    assert (record["stage"], record["username"]) == ("token", "alice")
    assert (record["resource"], record["action"]) == ("service-a", "read")
    spies.request_access.assert_not_called()
    assert env.opa.requests == []


def test_client_identity_headers_never_reach_opa(env):
    request = make_request(headers=bearer(token(env)) + [
        ("X-User", "mallory"), ("X-Roles", "admin"), ("X-Device-Trusted", "true"),
    ])
    run(env, request)
    assert opa_input(env)["subject"]["user"] == "alice"
    assert "mallory" not in env.opa.requests[0].content.decode()


def test_request_access_receives_the_inner_object_once(env, spies):
    run_bearer(env)
    spies.request_access.assert_awaited_once()
    args, kwargs = spies.request_access.call_args
    assert set(args[0]) == {"subject", "resource", "action", "context"}
    assert "input" not in args[0]
    assert kwargs["http"] is env.runtime.policy_http
    assert kwargs["decision_url"] == DECISION_URL
    assert kwargs["timeout_seconds"] == 2.0
    assert json.loads(env.opa.requests[0].content) == {"input": args[0]}


# PA directives
@pytest.mark.parametrize(
    "reason,stage", [(UNTRUSTED, "context"), (WINDOW, "context"), (DEFAULT_DENY, "policy")]
)
def test_policy_denials(env, reason, stage):
    env.opa.body = deny_body(reason)
    result = run_bearer(env)
    assert_denied(result, 403, reason)
    record = record_of(env)
    assert (record["verdict"], record["stage"], record["reason"]) == ("DENY", stage, reason)


def test_permit_matches_the_upstream_allowlist(env):
    result = run_bearer(env)
    assert result.upstream in UPSTREAMS
    assert result.response is None
    assert record_of(env)["verdict"] == "ALLOW"


def bad(name, effect, upstream, status, reason, stage):
    return pytest.param(EnforcementDirective(effect, upstream, status, reason, stage), id=name)


BAD_DIRECTIVES = [
    bad("unknown-effect", "MAYBE", None, 403, DEFAULT_DENY, "policy"),
    bad("permit-no-upstream", "PERMIT", None, 200, GRANTED, "policy"),
    bad("permit-wrong-upstream", "PERMIT", "service-b", 200, GRANTED, "policy"),
    bad("permit-bad-triple", "PERMIT", "service-a", 200, UNTRUSTED, "context"),
    bad("deny-bad-status", "DENY", None, 200, DEFAULT_DENY, "policy"),
    bad("deny-bad-triple", "DENY", None, 403, GRANTED, "policy"),
    bad("permit-403", "PERMIT", "service-a", 403, GRANTED, "policy"),
    bad("permit-float", "PERMIT", "service-a", 200.0, GRANTED, "policy"),
    bad("deny-upstream", "DENY", "service-a", 403, DEFAULT_DENY, "policy"),
    bad("deny-503", "DENY", None, 503, EVAL_ERROR, "unavailable"),
    bad("unavailable-403", "UNAVAILABLE", None, 403, DEFAULT_DENY, "policy"),
    bad("foreign-reason", "DENY", None, 403, UNKNOWN_MAPPING, "policy"),
    bad("malformed", "DENY", None, 403, [], "policy"),
    pytest.param(None, id="no-directive"),
]


@pytest.mark.parametrize("directive", BAD_DIRECTIVES)
def test_inconsistent_directives_fail_closed(env, monkeypatch, directive):
    monkeypatch.setattr(enforcement, "request_access", AsyncMock(return_value=directive))
    result = run_bearer(env)
    assert_denied(result, 503, EVAL_ERROR)
    record = record_of(env)
    assert (record["verdict"], record["stage"]) == ("DENY", "unavailable")
    assert record["reason"] == EVAL_ERROR


def test_exactly_one_policy_call_without_caching(env):
    for _ in range(3):
        run_bearer(env)
    assert len(env.opa.requests) == 3


# real PA and OPA transport
@pytest.mark.parametrize("status", [408, 502, 503, 504])
def test_availability_statuses_are_engine_unavailable(env, status):
    env.opa.status = status
    assert_denied(run_bearer(env), 503, ENGINE_DOWN)
    assert record_of(env)["reason"] == ENGINE_DOWN


@pytest.mark.parametrize("status", [301, 400, 404, 429, 500])
def test_other_statuses_are_evaluation_errors(env, status):
    env.opa.status = status
    assert_denied(run_bearer(env), 503, EVAL_ERROR)


@pytest.mark.parametrize(
    "error", [httpx.ConnectTimeout("slow"), httpx.ReadTimeout("slow"), httpx.ConnectError("refused")]
)
def test_transport_failures_are_engine_unavailable(env, error):
    env.opa.error = error
    assert_denied(run_bearer(env), 503, ENGINE_DOWN)
    assert len(env.opa.requests) == 1


INVALID_BODIES = [
    pytest.param({"raw": b"{not json"}, id="invalid-json"),
    pytest.param({"raw": b""}, id="empty"),
    pytest.param({"raw": b"null"}, id="null"),
    pytest.param({"body": {}}, id="missing-result"),
    pytest.param({"body": {"result": {"allow": 1, "reason": GRANTED}}}, id="numeric-allow"),
    pytest.param({"body": {"result": {"allow": True, "reason": "because"}}}, id="unknown-reason"),
    pytest.param({"body": {"result": {"allow": True, "reason": UNTRUSTED}}}, id="inconsistent"),
    pytest.param({"body": {**ALLOW_BODY, "errors": [{"code": "x"}]}}, id="errors-array"),
    pytest.param({"body": {**ALLOW_BODY, "errors": "malformed"}}, id="errors-non-array"),
]


@pytest.mark.parametrize("case", INVALID_BODIES)
def test_invalid_decisions_are_evaluation_errors(env, case):
    for name, value in case.items():
        setattr(env.opa, name, value)
    assert_denied(run_bearer(env), 503, EVAL_ERROR)
    assert record_of(env)["stage"] == "unavailable"


def test_valid_deny_over_http(env):
    env.opa.body = deny_body(DEFAULT_DENY)
    assert_denied(run_bearer(env), 403, DEFAULT_DENY)


# terminal audit gate
OUTCOMES = [
    pytest.param("allow", "ALLOW", "policy", GRANTED, id="allow"),
    pytest.param("context", "DENY", "context", UNTRUSTED, id="policy-deny"),
    pytest.param(503, "DENY", "unavailable", ENGINE_DOWN, id="engine-down"),
    pytest.param(500, "DENY", "unavailable", EVAL_ERROR, id="eval-error"),
    pytest.param("deny", "DENY", "policy", DEFAULT_DENY, id="role-deny"),
    pytest.param("missing", "DENY", "token", "missing token", id="missing"),
    pytest.param("unknown", "DENY", "policy", UNKNOWN_MAPPING, id="unknown"),
    pytest.param("inactive", "DENY", "revocation", "session not active", id="inactive"),
    pytest.param("roles", "DENY", "token", "invalid token", id="roles"),
]


def run_case(env, case):
    if case == "missing":
        return run(env, make_request())
    if case == "unknown":
        return run_bearer(env, service="x")
    if case == "roles":
        return run_bearer(env, realm_access={"roles": [1]})
    if case == "inactive":
        env.identity.body = {"active": False}
    elif case in ("context", "deny"):
        env.opa.body = deny_body(UNTRUSTED if case == "context" else DEFAULT_DENY)
    elif isinstance(case, int):
        env.opa.status = case
    return run_bearer(env)


@pytest.mark.parametrize("case,verdict,stage,reason", OUTCOMES)
def test_one_record_and_one_gate_call(env, spies, case, verdict, stage, reason):
    run_case(env, case)
    assert spies.build_audit_record.call_count == 1
    spies.record_terminal_audit.assert_awaited_once()
    record = record_of(env)
    assert set(record) == {
        "ts", "request_id", "username", "resource", "action",
        "verdict", "stage", "reason", "latency_ms",
    }
    assert (record["verdict"], record["stage"], record["reason"]) == (verdict, stage, reason)
    assert env.fallbacks == []


@pytest.mark.parametrize("case,verdict,stage,reason", OUTCOMES)
@pytest.mark.parametrize("outcome", [CONFIRMED_ROLLBACK, INDETERMINATE])
def test_audit_failure_overrides_every_outcome(env, spies, case, verdict, stage, reason, outcome):
    env.writer.error = AuditWriteError(outcome, "OperationalError")
    result = run_case(env, case)
    assert_denied(result, 503, AUDIT_DOWN)
    spies.record_terminal_audit.assert_awaited_once()
    record = record_of(env)
    assert (record["verdict"], record["stage"], record["reason"]) == (verdict, stage, reason)
    assert env.fallbacks == [dict(
        request_id=result.request_id, verdict=verdict, stage=stage, reason=reason,
        failure_class="OperationalError", write_outcome=outcome,
    )]


def test_audit_failure_response_is_returned_unchanged(env, monkeypatch):
    env.writer.error = AuditWriteError(INDETERMINATE, "OperationalError")
    real_gate = enforcement.record_terminal_audit
    responses = []

    async def capture(record):
        gate = await real_gate(record)
        responses.append(gate.response)
        return gate

    monkeypatch.setattr(enforcement, "record_terminal_audit", capture)
    result = run_bearer(env)
    assert_denied(result, 503, AUDIT_DOWN)
    assert result.response is responses[0]


def test_mapping_and_auth_failures_also_gate(env, spies):
    run_bearer(env, service="x")
    spies.record_terminal_audit.assert_awaited_once()
    run(env, make_request())
    assert spies.record_terminal_audit.call_count == 2
    assert len(env.writer.records) == 2


def test_no_second_audit_attempt_after_failure(env, spies):
    env.writer.error = AuditWriteError(CONFIRMED_ROLLBACK, "OperationalError")
    run_bearer(env)
    assert len(env.writer.records) == 1
    spies.record_terminal_audit.assert_awaited_once()


# processing order
def test_successful_order(env, spies):
    run_bearer(env)
    assert [call[0] for call in spies.mock_calls] == [
        "new_request_id", "authenticate_request", "map_request", "current_hour",
        "build_trusted_input", "request_access", "elapsed_ms",
        "build_audit_record", "record_terminal_audit",
    ]


def test_auth_failure_skips_every_later_check(env, spies):
    run(env, make_request())
    assert [call[0] for call in spies.mock_calls] == [
        "new_request_id", "authenticate_request", "elapsed_ms",
        "build_audit_record", "record_terminal_audit", "deny_response",
    ]


async def pause_at(env, monkeypatch, name):
    """Pause a real call so the test controls when it resumes."""
    started, release = asyncio.Event(), asyncio.Event()
    real = getattr(enforcement, name)

    async def pending(*args, **kwargs):
        started.set()
        await release.wait()
        return await real(*args, **kwargs)

    monkeypatch.setattr(enforcement, name, pending)
    request = make_request(headers=bearer(token(env)))
    task = asyncio.create_task(enforce_request(request, service="a", runtime=env.runtime))
    await asyncio.wait_for(started.wait(), timeout=5)
    return task, release


def test_allow_is_withheld_until_the_audit_confirms(env, monkeypatch):
    async def scenario():
        task, release = await pause_at(env, monkeypatch, "record_terminal_audit")
        assert not task.done()
        release.set()
        result = await asyncio.wait_for(task, timeout=5)
        assert result.upstream == "service-a"

    asyncio.run(scenario())


# reliability and isolation
def test_body_is_never_read_and_request_is_unchanged(env):
    request = make_request(method="POST", headers=bearer(token(env)), query=b"a=1")
    before = (request.method, request.url.path, request.url.query, list(request.headers.raw))
    run(env, request)
    request.receive.assert_not_called()
    assert (request.method, request.url.path, request.url.query, list(request.headers.raw)) == before


def test_no_forwarding_or_direct_opa_or_writer_import():
    for name in ("forward_request", "query_opa", "write_audit", "log_audit_fallback"):
        assert not hasattr(enforcement, name)


def test_forwarding_is_never_called(env, monkeypatch):
    import app.api.forwarding as forwarding

    forbidden = Mock(side_effect=AssertionError("PEP-4 must not forward"))
    monkeypatch.setattr(forwarding, "forward_request", forbidden)
    run_bearer(env)
    forbidden.assert_not_called()


def test_no_secret_appears_in_the_result_or_record(env):
    access = token(env)
    start = new_session(env, access)
    env.opa.body = {**deny_body(UNTRUSTED), "debug": PEP_SECRET}
    result = run(env, make_request(headers=bearer(access)))
    rendered = json.dumps(record_of(env)) + result.response.body.decode()
    for secret in (access, PEP_SECRET, start.session_id, start.csrf_token, REG_TOKEN):
        assert secret not in rendered


def test_result_is_frozen_and_rejects_contradictory_states(env):
    result = run_bearer(env)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.upstream = "service-b"
    with pytest.raises(ValueError):
        EnforcementResult("a" * 32, None, None)
    with pytest.raises(ValueError):
        EnforcementResult("a" * 32, "service-a", JSONResponse({}, status_code=403))


def test_cancellation_propagates(env, monkeypatch):
    async def scenario():
        task, _ = await pause_at(env, monkeypatch, "request_access")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=5)

    asyncio.run(scenario())
    assert env.writer.records == []


def test_unexpected_programming_errors_stay_visible(env, monkeypatch):
    monkeypatch.setattr(
        enforcement, "map_request", Mock(side_effect=RuntimeError("defect"))
    )
    with pytest.raises(RuntimeError, match="defect"):
        run_bearer(env)
    assert env.writer.records == []


def test_runtime_resources_remain_open(env):
    run_bearer(env)
    for client in env.clients:
        assert not client.is_closed


def test_concurrent_requests_do_not_share_state(env):
    alice = token(env)
    bob = token(env, sub="bob-id", preferred_username="bob")

    async def scenario():
        return await asyncio.gather(
            enforce_request(
                make_request(headers=bearer(alice)), service="a", runtime=env.runtime
            ),
            enforce_request(
                make_request(headers=bearer(bob)), service="b", runtime=env.runtime
            ),
        )

    first, second = asyncio.run(scenario())
    assert first.request_id != second.request_id
    assert (first.upstream, second.upstream) == ("service-a", "service-b")
    users = {r["request_id"]: r["username"] for r in env.writer.records}
    assert users[first.request_id] == "alice"
    assert users[second.request_id] == "bob"
    assert len(env.writer.records) == 2
