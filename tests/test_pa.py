"""Tests for the Policy Administrator.
The real app.policy.query_opa runs against httpx.MockTransport. No OPA server,
Docker, database or network is used. asyncio.run avoids any async pytest plugin.
"""

import asyncio
import copy
import dataclasses
import json

import httpx
import pytest

from app import pa
from app.pa import EnforcementDirective, request_access
from app.policy import PolicyTransportError

DECISION_URL = "http://opa:8181/v1/data/ztx/authz/decision"
SECRET = "lab-opa-secret"
TOKEN_LIKE = "eyJhbGciOiJSUzI1NiJ9.payload.signature"

GRANTED = "granted by role permission"
UNTRUSTED = "untrusted device"
WINDOW = "outside access window"
DEFAULT_DENY = "no rule grants this action (deny by default)"
ENGINE_DOWN = "policy engine unavailable"
EVAL_ERROR = "policy evaluation error"

APPROVED_REASONS = {GRANTED, UNTRUSTED, WINDOW, DEFAULT_DENY, ENGINE_DOWN, EVAL_ERROR}
DROP = object()


def make_input(resource="service-a", action="read"):
    return {
        "subject": {"user": "alice", "roles": ["service_a_user"]},
        "resource": resource,
        "action": action,
        "context": {"device_trusted": True, "hour": 10},
    }


def recorder(response=None, error=None):
    calls = []

    def handler(request):
        calls.append(request)
        if error is not None:
            raise error
        return response

    return handler, calls


def decide(handler, *, payload=None, timeout_seconds=2.0, decision_url=DECISION_URL):
    data = make_input() if payload is None else payload

    async def scenario():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await request_access(
                data,
                http=client,
                decision_url=decision_url,
                timeout_seconds=timeout_seconds,
            )

    return asyncio.run(scenario())


def decision_response(allow, reason, status=200):
    return httpx.Response(status, json={"result": {"allow": allow, "reason": reason}})


def result_body(*, allow=DROP, reason=DROP, extra=None):
    result = {}
    if allow is not DROP:
        result["allow"] = allow
    if reason is not DROP:
        result["reason"] = reason
    if extra:
        result.update(extra)
    return {"result": result}


def response_for(status, variant):
    if variant == "errors":
        return httpx.Response(
            status,
            json={
                "errors": [{"code": "internal_error"}],
                "result": {"allow": True, "reason": GRANTED},
            },
        )
    if variant == "no_errors":
        return httpx.Response(status, json={"result": {"allow": False, "reason": DEFAULT_DENY}})
    if variant == "valid_allow":
        return httpx.Response(status, json={"result": {"allow": True, "reason": GRANTED}})
    return httpx.Response(status, content=b"{not json")


def assert_directive(directive, effect, upstream, status, reason, stage):
    assert isinstance(directive, EnforcementDirective)
    assert directive.effect == effect
    assert directive.upstream == upstream
    assert directive.status == status
    assert directive.reason == reason
    assert directive.stage == stage


def assert_unavailable(directive, reason):
    assert_directive(directive, "UNAVAILABLE", None, 503, reason, "unavailable")


# --- A. valid decisions --------------------------------------------------------

@pytest.mark.parametrize("resource", ["service-a", "service-b"])
def test_permit_uses_the_trusted_resource(resource):
    handler, calls = recorder(decision_response(True, GRANTED))
    directive = decide(handler, payload=make_input(resource=resource))
    assert_directive(directive, "PERMIT", resource, 200, GRANTED, "policy")
    assert len(calls) == 1


@pytest.mark.parametrize("action", ["read", "write"])
def test_permit_is_independent_of_the_action(action):
    handler, _ = recorder(decision_response(True, GRANTED))
    directive = decide(handler, payload=make_input(action=action))
    assert_directive(directive, "PERMIT", "service-a", 200, GRANTED, "policy")


@pytest.mark.parametrize(
    "reason,stage",
    [(UNTRUSTED, "context"), (WINDOW, "context"), (DEFAULT_DENY, "policy")],
)
def test_valid_denials(reason, stage):
    handler, _ = recorder(decision_response(False, reason))
    directive = decide(handler)
    assert_directive(directive, "DENY", None, 403, reason, stage)


def test_directive_is_immutable():
    handler, _ = recorder(decision_response(True, GRANTED))
    directive = decide(handler)
    with pytest.raises(dataclasses.FrozenInstanceError):
        directive.effect = "DENY"
    with pytest.raises(dataclasses.FrozenInstanceError):
        directive.upstream = "service-b"


def test_unrelated_metadata_does_not_influence_the_directive():
    body = {
        "result": {
            "allow": True,
            "reason": GRANTED,
            "effect": "DENY",
            "status": 403,
            "stage": "context",
            "metrics": {"eval_ms": 3},
        },
        "decision_id": "abc123",
        "metrics": {"latency": 5},
    }
    handler, _ = recorder(httpx.Response(200, json=body))
    assert_directive(decide(handler), "PERMIT", "service-a", 200, GRANTED, "policy")


def test_opa_supplied_upstream_cannot_override_the_trusted_resource():
    body = {"result": {"allow": True, "reason": GRANTED, "upstream": "service-b"}}
    handler, _ = recorder(httpx.Response(200, json=body))
    directive = decide(handler, payload=make_input(resource="service-a"))
    assert_directive(directive, "PERMIT", "service-a", 200, GRANTED, "policy")


def test_opa_supplied_url_cannot_become_the_upstream():
    body = {"result": {"allow": True, "reason": GRANTED, "upstream": "http://evil.example"}}
    handler, _ = recorder(httpx.Response(200, json=body))
    assert_directive(decide(handler), "PERMIT", "service-a", 200, GRANTED, "policy")


# --- B. transport failures -----------------------------------------------------

@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectTimeout("connect timed out"),
        httpx.ReadTimeout("read timed out"),
        httpx.WriteTimeout("write timed out"),
        httpx.PoolTimeout("pool timed out"),
        httpx.ConnectError("connection refused"),
        httpx.ReadError("read failed"),
        httpx.WriteError("write failed"),
        httpx.RemoteProtocolError("bad protocol"),
        httpx.LocalProtocolError("local protocol"),
        httpx.InvalidURL("malformed endpoint"),
    ],
)
def test_transport_failures_are_engine_unavailable(error):
    handler, calls = recorder(error=error)
    assert_unavailable(decide(handler), ENGINE_DOWN)
    assert len(calls) == 1


def test_policy_transport_error_boundary(monkeypatch):
    async def boom(*args, **kwargs):
        raise PolicyTransportError()

    monkeypatch.setattr(pa, "query_opa", boom)

    async def scenario():
        transport = httpx.MockTransport(lambda request: httpx.Response(200))
        async with httpx.AsyncClient(transport=transport) as client:
            return await request_access(
                make_input(), http=client, decision_url=DECISION_URL, timeout_seconds=2.0
            )

    assert_unavailable(asyncio.run(scenario()), ENGINE_DOWN)


def test_transport_failure_is_not_retried():
    handler, calls = recorder(error=httpx.ConnectError("refused"))
    decide(handler)
    assert len(calls) == 1


# --- C. HTTP classification ----------------------------------------------------

@pytest.mark.parametrize("status", [408, 502, 503, 504])
@pytest.mark.parametrize("variant", ["errors", "no_errors", "valid_allow", "malformed"])
def test_availability_statuses_are_engine_unavailable(status, variant):
    handler, calls = recorder(response_for(status, variant))
    assert_unavailable(decide(handler), ENGINE_DOWN)
    assert len(calls) == 1


@pytest.mark.parametrize("status", [400, 500])
@pytest.mark.parametrize("variant", ["errors", "no_errors", "valid_allow", "malformed"])
def test_http_400_and_500_are_evaluation_errors(status, variant):
    handler, calls = recorder(response_for(status, variant))
    assert_unavailable(decide(handler), EVAL_ERROR)
    assert len(calls) == 1


@pytest.mark.parametrize("status", [201, 204, 301, 302, 307, 308, 401, 403, 404, 429])
def test_other_non_200_statuses_are_evaluation_errors(status):
    handler, calls = recorder(response_for(status, "valid_allow"))
    assert_unavailable(decide(handler), EVAL_ERROR)
    assert len(calls) == 1


@pytest.mark.parametrize("status", [201, 204, 301, 400, 408, 500, 502, 503, 504])
def test_non_200_responses_are_never_parsed(monkeypatch, status):
    def boom(self, **kwargs):
        raise AssertionError("json() must not be called on a non-200 response")

    monkeypatch.setattr(httpx.Response, "json", boom)
    handler, _ = recorder(httpx.Response(status, content=b"{not json"))
    reason = ENGINE_DOWN if status in (408, 502, 503, 504) else EVAL_ERROR
    assert_unavailable(decide(handler), reason)


def test_errors_array_never_overrides_a_non_200_status():
    handler, _ = recorder(response_for(503, "errors"))
    assert_unavailable(decide(handler), ENGINE_DOWN)


# --- D. HTTP 200 body validation -----------------------------------------------

@pytest.mark.parametrize(
    "raw",
    [
        b"{not json",
        b"\xff\xfe\x00",
        b"",
        b"null",
        b'"a string"',
        b"42",
        b"true",
        b"false",
        b"[1, 2]",
        b"[]",
    ],
)
def test_unusable_http_200_bodies(raw):
    handler, _ = recorder(httpx.Response(200, content=raw))
    assert_unavailable(decide(handler), EVAL_ERROR)


def test_json_null_is_serialised_explicitly():
    assert json.dumps(None).encode("utf-8") == b"null"
    handler, _ = recorder(httpx.Response(200, content=json.dumps(None).encode("utf-8")))
    assert_unavailable(decide(handler), EVAL_ERROR)


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"errors": []},
        {"result": None},
        {"result": []},
        {"result": [{"allow": True, "reason": GRANTED}]},
        {"result": "decision"},
        {"result": 42},
        {"result": True},
        {"result": {}},
    ],
)
def test_missing_or_malformed_result(body):
    handler, _ = recorder(httpx.Response(200, json=body))
    assert_unavailable(decide(handler), EVAL_ERROR)


@pytest.mark.parametrize("errors", [[{"code": "internal_error"}], ["boom"], [None], [1, 2]])
def test_non_empty_errors_array_blocks_even_a_valid_allow(errors):
    body = {"errors": errors, "result": {"allow": True, "reason": GRANTED}}
    handler, _ = recorder(httpx.Response(200, json=body))
    assert_unavailable(decide(handler), EVAL_ERROR)


def test_empty_errors_array_allows_a_valid_decision():
    body = {"errors": [], "result": {"allow": True, "reason": GRANTED}}
    handler, _ = recorder(httpx.Response(200, json=body))
    assert_directive(decide(handler), "PERMIT", "service-a", 200, GRANTED, "policy")


def test_absent_errors_field_allows_a_valid_decision():
    handler, _ = recorder(decision_response(True, GRANTED))
    assert_directive(decide(handler), "PERMIT", "service-a", 200, GRANTED, "policy")


@pytest.mark.parametrize("errors", ["boom", "", {"code": "x"}, {}, 1, 0, True, False, None])
def test_malformed_errors_field_rejects_an_otherwise_valid_grant(errors):
    body = {"errors": errors, "result": {"allow": True, "reason": GRANTED}}
    handler, _ = recorder(httpx.Response(200, json=body))
    assert_unavailable(decide(handler), EVAL_ERROR)


def test_json_recursion_error_is_an_evaluation_error(monkeypatch):
    def fail_decode(self):
        raise RecursionError()

    monkeypatch.setattr(httpx.Response, "json", fail_decode)
    handler, _ = recorder(httpx.Response(200, content=b"{}"))
    assert_unavailable(decide(handler), EVAL_ERROR)


# --- E. strict allow validation ------------------------------------------------

@pytest.mark.parametrize(
    "allow",
    [DROP, "true", "false", "True", "False", 1, 0, 1.0, 0.0, None, [], {}, [True], {"a": 1}],
)
def test_non_boolean_allow_is_rejected(allow):
    handler, _ = recorder(httpx.Response(200, json=result_body(allow=allow, reason=GRANTED)))
    assert_unavailable(decide(handler), EVAL_ERROR)


@pytest.mark.parametrize("allow", [1, 0, 1.0, 0.0])
def test_numeric_allow_is_rejected_for_denial_reasons(allow):
    handler, _ = recorder(httpx.Response(200, json=result_body(allow=allow, reason=UNTRUSTED)))
    assert_unavailable(decide(handler), EVAL_ERROR)


# --- F. strict reason validation -----------------------------------------------

@pytest.mark.parametrize(
    "reason",
    [
        DROP,
        "",
        "   ",
        "\t",
        " granted by role permission",
        "granted by role permission ",
        "Granted by role permission",
        "GRANTED BY ROLE PERMISSION",
        "granted  by role permission",
        "unknown reason",
        None,
        1,
        True,
        [],
        {},
        ["granted by role permission"],
        {"reason": GRANTED},
        "invalid token",
        "missing token",
        "session not active",
        "unknown resource or method",
        "policy engine unavailable",
        "policy evaluation error",
        "audit storage unavailable",
    ],
)
def test_unapproved_reason_is_rejected(reason):
    handler, _ = recorder(httpx.Response(200, json=result_body(allow=True, reason=reason)))
    assert_unavailable(decide(handler), EVAL_ERROR)


@pytest.mark.parametrize(
    "allow,reason",
    [
        (True, UNTRUSTED),
        (True, WINDOW),
        (True, DEFAULT_DENY),
        (False, GRANTED),
    ],
)
def test_inconsistent_allow_reason_combinations(allow, reason):
    handler, _ = recorder(decision_response(allow, reason))
    assert_unavailable(decide(handler), EVAL_ERROR)


# --- G. integration and reliability --------------------------------------------

def test_exact_trusted_input_reaches_opa_wrapped_once():
    payload = make_input(resource="service-b", action="write")
    handler, calls = recorder(decision_response(True, GRANTED))
    decide(handler, payload=payload)
    body = json.loads(calls[0].content)
    assert set(body) == {"input"}
    assert body["input"] == payload


def test_supplied_decision_url_and_method_are_used():
    url = "http://opa.internal:9999/v1/data/ztx/authz/decision"
    handler, calls = recorder(decision_response(True, GRANTED))
    decide(handler, decision_url=url)
    assert str(calls[0].url) == url
    assert calls[0].method == "POST"


@pytest.mark.parametrize("seconds", [2.0, 1.5, 0.5])
def test_explicit_timeout_is_propagated(seconds):
    handler, calls = recorder(decision_response(True, GRANTED))
    decide(handler, timeout_seconds=seconds)
    timeout = calls[0].extensions["timeout"]
    assert set(timeout) == {"connect", "read", "write", "pool"}
    assert set(timeout.values()) == {seconds}


def test_trusted_input_is_not_mutated():
    payload = make_input()
    before = copy.deepcopy(payload)
    handler, _ = recorder(decision_response(True, GRANTED))
    decide(handler, payload=payload)
    assert payload == before


def test_supplied_client_stays_open_and_reusable():
    handler, calls = recorder(decision_response(True, GRANTED))

    async def scenario():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            first = await request_access(
                make_input(), http=client, decision_url=DECISION_URL, timeout_seconds=2.0
            )
            assert not client.is_closed
            second = await request_access(
                make_input(), http=client, decision_url=DECISION_URL, timeout_seconds=2.0
            )
            assert not client.is_closed
            return first, second

    first, second = asyncio.run(scenario())
    assert first.effect == second.effect == "PERMIT"
    assert len(calls) == 2


def test_cancellation_propagates():
    async def scenario():
        started = asyncio.Event()

        class BlockingTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                started.set()
                await asyncio.Event().wait()

        async with httpx.AsyncClient(transport=BlockingTransport()) as client:
            task = asyncio.create_task(
                request_access(
                    make_input(), http=client, decision_url=DECISION_URL, timeout_seconds=2.0
                )
            )
            await asyncio.wait_for(started.wait(), timeout=2.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=2.0)

    asyncio.run(scenario())


def test_directive_never_carries_opa_response_text():
    body = {"result": {"allow": True, "reason": f"leak {TOKEN_LIKE} {SECRET}"}}
    handler, _ = recorder(httpx.Response(200, json=body))
    directive = decide(handler)
    assert_unavailable(directive, EVAL_ERROR)
    rendered = str(dataclasses.asdict(directive))
    assert TOKEN_LIKE not in rendered
    assert SECRET not in rendered


def test_transport_failure_directive_hides_exception_text():
    handler, _ = recorder(error=httpx.ConnectError(f"refused {SECRET} {DECISION_URL}"))
    directive = decide(handler)
    assert_unavailable(directive, ENGINE_DOWN)
    rendered = str(dataclasses.asdict(directive))
    assert SECRET not in rendered
    assert DECISION_URL not in rendered


def test_failure_directives_are_fixed_and_never_name_an_upstream():
    cases = [
        httpx.Response(503, json={"result": {"allow": True, "reason": GRANTED}}),
        httpx.Response(400, content=b"{}"),
        httpx.Response(200, content=b"null"),
        httpx.Response(
            200,
            json={"errors": [{"code": "x"}], "result": {"allow": True, "reason": GRANTED}},
        ),
        httpx.Response(200, json=result_body(allow=1, reason=GRANTED)),
        httpx.Response(200, json=result_body(allow=True, reason=UNTRUSTED)),
        httpx.Response(200, json=result_body(allow=False, reason=GRANTED)),
    ]
    for response in cases:
        handler, _ = recorder(response)
        directive = decide(handler)
        assert directive.effect == "UNAVAILABLE"
        assert directive.upstream is None
        assert directive.status == 503
        assert directive.reason in APPROVED_REASONS
