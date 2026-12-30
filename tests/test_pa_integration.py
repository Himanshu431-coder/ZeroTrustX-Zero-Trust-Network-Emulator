"""PA integration with test-only orchestration, a fake writer and a forwarding spy."""

import asyncio
import json
import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
import pytest
from fastapi.responses import JSONResponse

from app.api.audit_gate import AuditGateResult, record_terminal_audit
from app.api import context
from app.api.forwarding import UPSTREAMS
from app.api.responses import deny_response
from app.audit.errors import CONFIRMED_ROLLBACK, INDETERMINATE, AuditWriteError
from app.audit.validation import validate_record
from app.mapping import map_request
from app.pa import EnforcementDirective, request_access

DECISION_URL = "http://opa:8181/v1/data/ztx/authz/decision"

GRANTED = "granted by role permission"
UNTRUSTED = "untrusted device"
WINDOW = "outside access window"
DEFAULT_DENY = "no rule grants this action (deny by default)"
ENGINE_DOWN = "policy engine unavailable"
EVAL_ERROR = "policy evaluation error"
UNKNOWN_MAPPING = "unknown resource or method"
AUDIT_DOWN = "audit storage unavailable"

TOKEN_LIKE = "eyJhbGciOiJSUzI1NiJ9.payload.signature"
SECRET = "lab-integration-secret"

NOW = datetime(2026, 12, 28, 4, 30, 0, 123456, tzinfo=timezone.utc)
EXPECTED_TS = "2026-12-28T04:30:00.123456Z"

CLAIMS = {
    "sub": "alice-id",
    "preferred_username": "alice",
    "realm_access": {"roles": ["service_a_user"]},
    "device_trusted": True,
}

ALLOW_BODY = {"result": {"allow": True, "reason": GRANTED}}
ERRORS_WITH_ALLOW = {**ALLOW_BODY, "errors": [{"code": "internal_error"}]}
SENSITIVE_CLAIMS = dict(CLAIMS, raw_token=TOKEN_LIKE, client_secret=SECRET)


def deny_body(reason):
    return {"result": {"allow": False, "reason": reason}}


@dataclass
class Trace:
    request_id: str = field(default_factory=context.new_request_id)
    directive: EnforcementDirective | None = None
    gate: AuditGateResult | None = None
    response: JSONResponse | None = None
    requests: list = field(default_factory=list)
    records: list = field(default_factory=list)
    fallbacks: list = field(default_factory=list)
    forwarded: list = field(default_factory=list)
    events: list = field(default_factory=list)


def run_sequence(
    monkeypatch, *, service="a", method="GET", claims=None,
    opa_status=200, opa_body=ALLOW_BODY, opa_raw=None, opa_error=None, audit_error=None,
):
    """Connect the existing modules from verified claims through the audit gate."""
    trace = Trace()
    identity = deepcopy(CLAIMS if claims is None else claims)

    def handler(request):
        trace.events.append("opa")
        trace.requests.append(request)
        if opa_error is not None:
            raise opa_error
        if opa_raw is not None:
            return httpx.Response(opa_status, content=opa_raw)
        return httpx.Response(opa_status, json=opa_body)

    def write(record):
        trace.events.append("audit")
        trace.records.append(record.copy())
        validate_record(record)
        if audit_error is not None:
            raise audit_error
        trace.events.append("written")
        return 1

    def fallback(**fields):
        trace.events.append("fallback")
        trace.fallbacks.append(fields)

    async def forward(upstream):
        trace.events.append("forward")
        trace.forwarded.append(upstream)

    monkeypatch.setattr("app.api.audit_gate.write_audit", write)
    monkeypatch.setattr("app.api.audit_gate.log_audit_fallback", fallback)

    async def scenario():
        resource, action = map_request(service, method)
        if resource is None or action is None:
            status, verdict, stage, reason = 403, "DENY", "policy", UNKNOWN_MAPPING
        else:
            payload = context.build_trusted_input(
                identity, resource=resource, action=action, hour=context.current_hour(NOW)
            )
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
                directive = await request_access(
                    payload, http=http, decision_url=DECISION_URL, timeout_seconds=2.0
                )
            trace.directive = directive
            status, stage, reason = directive.status, directive.stage, directive.reason
            verdict = "ALLOW" if directive.effect == "PERMIT" else "DENY"

        record = context.build_audit_record(
            request_id=trace.request_id,
            username=identity["preferred_username"],
            resource=resource,
            action=action,
            verdict=verdict,
            stage=stage,
            reason=reason,
            latency_ms=context.elapsed_ms(100.0, 100.25),
            now=NOW,
        )
        trace.gate = await record_terminal_audit(record)
        if not trace.gate.succeeded:
            trace.response = trace.gate.response
        elif trace.directive is not None and trace.directive.effect == "PERMIT":
            await forward(trace.directive.upstream)
        else:
            trace.response = deny_response(
                status=status, reason=reason, request_id=trace.request_id
            )

    asyncio.run(scenario())
    return trace


def assert_record(
    trace, verdict, stage, reason, resource="service-a", action="read", username="alice"
):
    assert re.fullmatch(r"[0-9a-f]{32}", trace.request_id)
    assert trace.records == [dict(
        ts=EXPECTED_TS, request_id=trace.request_id, username=username,
        resource=resource, action=action, verdict=verdict,
        stage=stage, reason=reason, latency_ms=250,
    )]
    assert type(trace.records[0]["latency_ms"]) is int


def assert_denial(trace, status, reason):
    assert trace.forwarded == []
    assert trace.response.status_code == status
    assert trace.response.headers["X-Request-ID"] == trace.request_id
    assert json.loads(trace.response.body) == {
        "verdict": "DENY",
        "reason": reason,
        "request_id": trace.request_id,
    }


def assert_written(trace, *, permit=False, mapped=True):
    assert trace.gate.succeeded is True
    assert trace.gate.response is None
    assert trace.fallbacks == []
    assert len(trace.requests) == int(mapped)
    expected = ["opa"] if mapped else []
    expected.extend(["audit", "written"])
    if permit:
        expected.append("forward")
    assert trace.events == expected


@pytest.mark.parametrize(
    "service,method,resource,action",
    [
        ("a", "GET", "service-a", "read"),
        ("a", "POST", "service-a", "write"),
        ("b", "HEAD", "service-b", "read"),
        ("b", "DELETE", "service-b", "write"),
    ],
)
def test_permit_after_audit(monkeypatch, service, method, resource, action):
    trace = run_sequence(monkeypatch, service=service, method=method, claims=SENSITIVE_CLAIMS)
    assert_written(trace, permit=True)
    request = trace.requests[0]
    assert request.method == "POST"
    assert str(request.url) == DECISION_URL
    assert "authorization" not in request.headers
    assert "cookie" not in request.headers
    assert request.extensions["timeout"] == dict.fromkeys(("connect", "read", "write", "pool"), 2.0)
    assert json.loads(request.content) == {
        "input": {
            "subject": {"user": "alice", "roles": ["service_a_user"]},
            "resource": resource,
            "action": action,
            "context": {"device_trusted": True, "hour": 10},
        }
    }
    assert trace.directive == EnforcementDirective("PERMIT", resource, 200, GRANTED, "policy")
    assert_record(trace, "ALLOW", "policy", GRANTED, resource, action)
    assert resource in UPSTREAMS
    assert trace.forwarded == [resource]
    assert trace.response is None


@pytest.mark.parametrize(
    "reason,stage",
    [(UNTRUSTED, "context"), (WINDOW, "context"), (DEFAULT_DENY, "policy")],
)
def test_policy_denial(monkeypatch, reason, stage):
    trace = run_sequence(monkeypatch, opa_body=deny_body(reason))
    assert_written(trace)
    assert trace.directive == EnforcementDirective("DENY", None, 403, reason, stage)
    assert_record(trace, "DENY", stage, reason)
    assert_denial(trace, 403, reason)


def test_verified_claims_reach_opa(monkeypatch):
    claims = {
        "preferred_username": "carol",
        "realm_access": {"roles": ["service_a_user", "service_b_user"]},
        "device_trusted": False,
    }
    trace = run_sequence(
        monkeypatch, service="b", method="PUT", claims=claims, opa_body=deny_body(UNTRUSTED)
    )
    assert_written(trace)
    payload = json.loads(trace.requests[0].content)["input"]
    assert payload["subject"] == {"user": "carol", "roles": ["service_a_user", "service_b_user"]}
    assert payload["context"]["device_trusted"] is False
    assert_record(trace, "DENY", "context", UNTRUSTED, "service-b", "write", "carol")
    assert_denial(trace, 403, UNTRUSTED)


def assert_unavailable(trace, reason):
    assert_written(trace)
    assert trace.directive == EnforcementDirective("UNAVAILABLE", None, 503, reason, "unavailable")
    assert_record(trace, "DENY", "unavailable", reason, "service-b", "write")
    assert_denial(trace, 503, reason)


@pytest.mark.parametrize(
    "error", [httpx.ConnectTimeout, httpx.ReadTimeout, httpx.ConnectError]
)
def test_opa_transport_failure(monkeypatch, error):
    trace = run_sequence(monkeypatch, service="b", method="DELETE", opa_error=error(SECRET))
    assert_unavailable(trace, ENGINE_DOWN)


@pytest.mark.parametrize("status", [408, 502, 503, 504, 400, 500, 404, 429, 301])
@pytest.mark.parametrize("body", [ALLOW_BODY, ERRORS_WITH_ALLOW], ids=["allow", "errors"])
def test_non_200_classification(monkeypatch, status, body):
    trace = run_sequence(
        monkeypatch, service="b", method="DELETE", opa_status=status, opa_body=body
    )
    reason = ENGINE_DOWN if status in (408, 502, 503, 504) else EVAL_ERROR
    assert_unavailable(trace, reason)


def invalid_result(name, **fields):
    return pytest.param({"opa_body": {"result": fields}}, id=name)


EVALUATION_CASES = [
    pytest.param({"opa_raw": b"{not json"}, id="invalid-json"),
    pytest.param({"opa_raw": b""}, id="empty-body"),
    pytest.param({"opa_raw": b"null"}, id="top-level-null"),
    pytest.param({"opa_body": {}}, id="empty-object"),
    pytest.param({"opa_body": {"errors": []}}, id="missing-result"),
    pytest.param({"opa_body": {"result": None}}, id="null-result"),
    pytest.param({"opa_body": {"result": "decision"}}, id="non-object-result"),
    invalid_result("missing-allow", reason=GRANTED),
    invalid_result("numeric-allow", allow=1, reason=GRANTED),
    invalid_result("string-allow", allow="true", reason=GRANTED),
    invalid_result("null-allow", allow=None, reason=GRANTED),
    invalid_result("missing-reason", allow=True),
    invalid_result("empty-reason", allow=True, reason=""),
    invalid_result("unknown-reason", allow=True, reason="because"),
    invalid_result("inconsistent-pair", allow=True, reason=UNTRUSTED),
    pytest.param({"opa_body": ERRORS_WITH_ALLOW}, id="errors-array-with-allow"),
    pytest.param({"opa_body": {**ALLOW_BODY, "errors": "malformed"}}, id="non-array-errors-with-allow"),
]


@pytest.mark.parametrize("case", EVALUATION_CASES)
def test_invalid_decisions(monkeypatch, case):
    trace = run_sequence(monkeypatch, service="b", method="DELETE", **case)
    assert_unavailable(trace, EVAL_ERROR)


AUDIT_SCENARIOS = [
    pytest.param({}, "ALLOW", "policy", GRANTED, id="permit"),
    pytest.param({"opa_body": {**deny_body(UNTRUSTED), "debug": SECRET}},
                 "DENY", "context", UNTRUSTED, id="deny"),
    pytest.param({"opa_error": httpx.ConnectError("refused")},
                 "DENY", "unavailable", ENGINE_DOWN, id="engine-unavailable"),
    pytest.param({"opa_status": 500}, "DENY", "unavailable", EVAL_ERROR, id="evaluation-error"),
]


@pytest.mark.parametrize("case,verdict,stage,reason", AUDIT_SCENARIOS)
@pytest.mark.parametrize("outcome", [CONFIRMED_ROLLBACK, INDETERMINATE])
def test_audit_failure_overrides_response(monkeypatch, case, verdict, stage, reason, outcome):
    trace = run_sequence(
        monkeypatch,
        claims=SENSITIVE_CLAIMS,
        audit_error=AuditWriteError(outcome, "OperationalError"),
        **case,
    )
    assert len(trace.requests) == 1
    assert trace.events == ["opa", "audit", "fallback"]
    assert trace.gate.succeeded is False
    assert trace.response is trace.gate.response
    assert_record(trace, verdict, stage, reason)
    assert_denial(trace, 503, AUDIT_DOWN)
    assert trace.fallbacks == [dict(
        request_id=trace.request_id, verdict=verdict, stage=stage,
        reason=reason, failure_class="OperationalError", write_outcome=outcome,
    )]


@pytest.mark.parametrize(
    "service,method,resource,action",
    [
        ("x", "GET", None, "read"),
        ("a", "TRACE", "service-a", None),
        ("x", "TRACE", None, None),
    ],
)
def test_unknown_mapping_skips_opa(monkeypatch, service, method, resource, action):
    trace = run_sequence(monkeypatch, service=service, method=method)
    assert_written(trace, mapped=False)
    assert trace.directive is None
    assert_record(trace, "DENY", "policy", UNKNOWN_MAPPING, resource, action)
    assert_denial(trace, 403, UNKNOWN_MAPPING)
