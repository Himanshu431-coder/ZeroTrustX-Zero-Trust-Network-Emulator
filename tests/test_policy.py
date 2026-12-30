"""Offline tests for the OPA HTTP client."""

import asyncio
import copy
import json
import traceback

import httpx
import pytest

from app.policy import PolicyTransportError, query_opa

DECISION_URL = "http://opa:8181/v1/data/ztx/authz/decision"
ELSEWHERE = "http://elsewhere.example/decision"
SECRET = "lab-opa-secret"
TOKEN_LIKE = "eyJhbGciOiJSUzI1NiJ9.payload.signature"

TRUSTED_INPUT = {
    "subject": {"user": "alice", "roles": ["service_a_user"]},
    "resource": "service-a",
    "action": "read",
    "context": {"device_trusted": True, "hour": 10},
}


def allow_response():
    return httpx.Response(
        200, json={"result": {"allow": True, "reason": "granted by role permission"}}
    )


def recorder(response=None, error=None):
    """Record requests and return a response or raise a simulated error."""
    calls = []

    def handler(request):
        calls.append(request)
        if error is not None:
            raise error
        return allow_response() if response is None else response

    return handler, calls


def query(
    handler,
    *,
    client_kwargs=None,
    trusted_input=None,
    timeout_seconds=2.0,
    decision_url=DECISION_URL,
):
    payload = TRUSTED_INPUT if trusted_input is None else trusted_input

    async def scenario():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(
            transport=transport, **(client_kwargs or {})
        ) as client:
            return await query_opa(
                client,
                decision_url=decision_url,
                trusted_input=payload,
                timeout_seconds=timeout_seconds,
            )

    return asyncio.run(scenario())


# Request construction


def test_request_is_post_to_the_configured_url():
    handler, calls = recorder()
    query(handler)
    assert calls[0].method == "POST"
    assert str(calls[0].url) == DECISION_URL
    assert calls[0].headers["content-type"] == "application/json"


def test_body_wraps_the_trusted_input_exactly_once():
    handler, calls = recorder()
    query(handler)
    assert json.loads(calls[0].content) == {"input": TRUSTED_INPUT}


def test_nested_values_and_scalar_types_survive_serialization():
    payload = {
        "subject": {"user": "bob", "roles": ["service_b_user", "extra_role"]},
        "resource": "service-b",
        "action": "write",
        "context": {"device_trusted": False, "hour": 0},
    }
    handler, calls = recorder()
    query(handler, trusted_input=payload)
    sent = json.loads(calls[0].content)["input"]
    assert sent == payload
    assert sent["context"]["device_trusted"] is False
    assert type(sent["context"]["hour"]) is int


def test_trusted_input_is_not_mutated():
    payload = copy.deepcopy(TRUSTED_INPUT)
    handler, _ = recorder()
    query(handler, trusted_input=payload)
    assert payload == TRUSTED_INPUT


def test_exactly_one_request_is_sent():
    handler, calls = recorder()
    query(handler)
    assert len(calls) == 1


# Timeout handling


def test_timeout_covers_connect_read_write_and_pool():
    handler, calls = recorder()
    query(handler)
    assert calls[0].extensions["timeout"] == {
        "connect": 2.0,
        "read": 2.0,
        "write": 2.0,
        "pool": 2.0,
    }


@pytest.mark.parametrize("seconds", [0.5, 1.5, 5.0])
def test_custom_timeout_is_propagated(seconds):
    handler, calls = recorder()
    query(handler, timeout_seconds=seconds)
    assert set(calls[0].extensions["timeout"].values()) == {seconds}


def test_request_timeout_overrides_a_longer_client_timeout():
    handler, calls = recorder()
    query(handler, client_kwargs={"timeout": 30.0})
    assert set(calls[0].extensions["timeout"].values()) == {2.0}


# Response preservation


@pytest.mark.parametrize(
    "body",
    [
        {"result": {"allow": True, "reason": "granted by role permission"}},
        {"result": {"allow": False, "reason": "untrusted device"}},
        {"result": {"allow": False, "reason": "outside access window"}},
        {},
        {"errors": [{"code": "internal_error", "message": "boom"}]},
        {"result": {"allow": "true", "reason": None}},
        {"result": "not-an-object"},
        {"result": {}},
        [1, 2, 3],
        "text",
        42,
        True,
        None,
    ],
)
def test_json_bodies_are_returned_untouched(body):
    # HTTPX 0.27 treats json=None as an empty body. Encode JSON null explicitly.
    raw = json.dumps(body).encode("utf-8")
    handler, calls = recorder(
        httpx.Response(200, content=raw, headers={"Content-Type": "application/json"})
    )
    response = query(handler)
    assert isinstance(response, httpx.Response)
    assert response.status_code == 200
    assert response.content == raw
    assert response.json() == body
    assert len(calls) == 1


@pytest.mark.parametrize("raw", [b"{not json", b"", b"\xff\xfe", b"null", b"[]"])
def test_raw_response_bytes_are_preserved(raw):
    handler, _ = recorder(httpx.Response(200, content=raw))
    response = query(handler)
    assert response.status_code == 200
    assert response.content == raw


def test_malformed_json_is_left_for_the_caller_to_reject():
    handler, _ = recorder(httpx.Response(200, content=b"{not json"))
    response = query(handler)
    with pytest.raises(json.JSONDecodeError):
        response.json()


@pytest.mark.parametrize(
    "status",
    [204, 301, 302, 307, 308, 400, 401, 403, 404, 408, 429, 500, 502, 503, 504],
)
def test_every_status_is_returned_without_interpretation_or_retry(status):
    body = b"" if status == 204 else b"payload"
    handler, calls = recorder(
        httpx.Response(status, headers={"location": ELSEWHERE}, content=body)
    )
    response = query(handler)
    assert response.status_code == status
    assert response.content == body
    assert len(calls) == 1


# Transport failures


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
        httpx.InvalidURL("malformed endpoint"),
    ],
)
def test_transport_failures_become_a_safe_policy_transport_error(error):
    handler, calls = recorder(error=error)
    with pytest.raises(PolicyTransportError) as excinfo:
        query(handler)
    exc = excinfo.value
    assert str(exc) == "policy engine unavailable"
    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True
    assert len(calls) == 1


def test_invalid_url_rejected_before_transport():
    handler, calls = recorder()
    with pytest.raises(PolicyTransportError) as excinfo:
        query(handler, decision_url="http://opa:invalid/decision")
    assert str(excinfo.value) == "policy engine unavailable"
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__suppress_context__ is True
    assert calls == []


def test_transport_error_output_hides_sensitive_details():
    underlying = f"refused {TOKEN_LIKE} {SECRET} {DECISION_URL}"
    handler, _ = recorder(error=httpx.ConnectError(underlying))
    with pytest.raises(PolicyTransportError) as excinfo:
        query(handler)
    exc = excinfo.value
    rendered = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    rendered += f"{exc!r} {exc.args}"
    assert TOKEN_LIKE not in rendered
    assert SECRET not in rendered
    assert DECISION_URL not in rendered
    assert underlying not in rendered


# Client isolation and lifecycle


def test_client_credentials_headers_cookies_and_params_are_not_inherited():
    handler, calls = recorder()
    query(
        handler,
        client_kwargs={
            "headers": {
                "Authorization": f"Bearer {TOKEN_LIKE}",
                "Cookie": "ztx_session=abc",
                "X-Custom": "leak",
                "User-Agent": "leak-agent",
            },
            "cookies": {"ztx_session": "abc"},
            "auth": ("user", SECRET),
            "params": {"leak": "1"},
        },
    )
    request = calls[0]
    for header in ("authorization", "cookie", "x-custom", "user-agent"):
        assert header not in request.headers
    assert request.url.query == b""
    assert SECRET.encode() not in request.content
    assert TOKEN_LIKE.encode() not in request.content


def test_redirects_are_not_followed_even_when_the_client_enables_them():
    handler, calls = recorder(httpx.Response(307, headers={"location": ELSEWHERE}))
    response = query(handler, client_kwargs={"follow_redirects": True})
    assert response.status_code == 307
    assert len(calls) == 1
    assert str(calls[0].url) == DECISION_URL


def test_supplied_client_stays_open_and_reusable():
    handler, calls = recorder()

    async def scenario():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            for _ in range(2):
                response = await query_opa(
                    client,
                    decision_url=DECISION_URL,
                    trusted_input=TRUSTED_INPUT,
                    timeout_seconds=2.0,
                )
                assert response.status_code == 200
                assert not client.is_closed

    asyncio.run(scenario())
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
                query_opa(
                    client,
                    decision_url=DECISION_URL,
                    trusted_input=TRUSTED_INPUT,
                    timeout_seconds=2.0,
                )
            )
            await asyncio.wait_for(started.wait(), timeout=5.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(scenario())
