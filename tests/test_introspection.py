
"""Tests for Keycloak token introspection.

Uses HTTPX MockTransport. No external network access is required.
"""

import asyncio
import base64
import traceback
from urllib.parse import parse_qs

import httpx
import pytest

from app.security.errors import IdentityUnavailable, SessionNotActive
from app.security.introspection import TIMEOUT_SECONDS, check_active


URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token/introspect"
CLIENT_ID = "ztx-pep"
CLIENT_SECRET = "lab-client-secret"
TOKEN = "eyJhbGciOiJSUzI1NiJ9.payload.signature"


def call(handler):
    """Run check_active once using an in-memory HTTP transport."""

    async def scenario():
        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(transport=transport) as client:
            return await check_active(
                client,
                introspection_url=URL,
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                token=TOKEN,
            )

    return asyncio.run(scenario())


def responder(response=None, error=None):
    """Record requests and return a response or raise an error."""
    calls = []

    def handler(request):
        calls.append(request)

        if error is not None:
            raise error

        return response

    return handler, calls


def render(exc):
    return "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    )


# Active and inactive sessions


def test_active_true_is_accepted():
    handler, calls = responder(
        httpx.Response(200, json={"active": True})
    )

    assert call(handler) is None
    assert len(calls) == 1


def test_exact_false_raises_session_not_active():
    handler, calls = responder(
        httpx.Response(200, json={"active": False})
    )

    with pytest.raises(SessionNotActive) as excinfo:
        call(handler)

    assert str(excinfo.value) == "revocation: session not active"
    assert len(calls) == 1


def test_other_introspection_fields_are_ignored_when_active():
    body = {
        "active": True,
        "username": "alice",
        "exp": 1800000300,
    }
    handler, _ = responder(httpx.Response(200, json=body))

    assert call(handler) is None


# Unusable active values


def test_missing_active_field_raises_identity_unavailable():
    handler, _ = responder(
        httpx.Response(200, json={"username": "alice"})
    )

    with pytest.raises(IdentityUnavailable):
        call(handler)


def test_empty_object_raises_identity_unavailable():
    handler, _ = responder(httpx.Response(200, json={}))

    with pytest.raises(IdentityUnavailable):
        call(handler)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "true",
        "false",
        "",
        1,
        0,
        0.0,
        [],
        {},
        ["true"],
        {"active": True},
    ],
)
def test_non_boolean_active_raises_identity_unavailable(value):
    handler, _ = responder(
        httpx.Response(200, json={"active": value})
    )

    with pytest.raises(IdentityUnavailable):
        call(handler)


# Malformed responses


def test_invalid_json_raises_identity_unavailable():
    handler, _ = responder(
        httpx.Response(200, content=b"{not json")
    )

    with pytest.raises(IdentityUnavailable):
        call(handler)


def test_invalid_encoding_raises_identity_unavailable():
    handler, _ = responder(
        httpx.Response(200, content=b"\xff\xfe\x00")
    )

    with pytest.raises(IdentityUnavailable):
        call(handler)


@pytest.mark.parametrize(
    "body",
    [[1, 2], "active", 42, True, None],
)
def test_non_object_json_raises_identity_unavailable(body):
    handler, _ = responder(httpx.Response(200, json=body))

    with pytest.raises(IdentityUnavailable):
        call(handler)


@pytest.mark.parametrize(
    "status",
    [204, 301, 400, 401, 403, 404, 500, 503],
)
def test_non_200_status_raises_identity_unavailable(status):
    handler, _ = responder(
        httpx.Response(status, json={"active": True})
    )

    with pytest.raises(IdentityUnavailable):
        call(handler)


# HTTPX transport failures


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectTimeout("connect timed out"),
        httpx.ReadTimeout("read timed out"),
        httpx.WriteTimeout("write timed out"),
        httpx.PoolTimeout("pool timed out"),
        httpx.ConnectError("connection refused"),
        httpx.ReadError("read failed"),
        httpx.RemoteProtocolError("bad protocol"),
        httpx.DecodingError("decode failed"),
        httpx.TooManyRedirects("too many redirects"),
        httpx.InvalidURL("malformed endpoint"),
    ],
)
def test_httpx_errors_raise_identity_unavailable(error):
    handler, calls = responder(error=error)

    with pytest.raises(IdentityUnavailable):
        call(handler)

    assert len(calls) == 1


# Request method, data and authentication


def test_request_is_post_to_the_supplied_url():
    handler, calls = responder(
        httpx.Response(200, json={"active": True})
    )

    call(handler)

    assert calls[0].method == "POST"
    assert str(calls[0].url) == URL


def test_token_is_form_encoded():
    handler, calls = responder(
        httpx.Response(200, json={"active": True})
    )

    call(handler)
    request = calls[0]

    assert request.headers["content-type"] == (
        "application/x-www-form-urlencoded"
    )
    assert parse_qs(request.content.decode()) == {"token": [TOKEN]}


def test_basic_auth_uses_supplied_credentials():
    handler, calls = responder(
        httpx.Response(200, json={"active": True})
    )

    call(handler)

    scheme, _, encoded = calls[0].headers["authorization"].partition(" ")

    assert scheme == "Basic"
    assert base64.b64decode(encoded).decode() == (
        f"{CLIENT_ID}:{CLIENT_SECRET}"
    )


def test_timeout_is_two_seconds():
    handler, calls = responder(
        httpx.Response(200, json={"active": True})
    )

    call(handler)
    timeout = calls[0].extensions["timeout"]

    assert TIMEOUT_SECONDS == 2.0
    assert set(timeout) == {"connect", "read", "write", "pool"}
    assert set(timeout.values()) == {2.0}


def test_request_timeout_overrides_longer_client_timeout():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"active": True})

    async def scenario():
        transport = httpx.MockTransport(handler)

        async with httpx.AsyncClient(
            transport=transport,
            timeout=30.0,
        ) as client:
            await check_active(
                client,
                introspection_url=URL,
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                token=TOKEN,
            )

    asyncio.run(scenario())

    assert set(calls[0].extensions["timeout"].values()) == {2.0}


# Retry prevention


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(503, json={"active": True}),
        httpx.Response(200, content=b"bad"),
        httpx.Response(200, json={}),
        httpx.Response(200, json={"active": False}),
    ],
)
def test_no_retry_on_any_failure(response):
    handler, calls = responder(response)

    with pytest.raises((IdentityUnavailable, SessionNotActive)):
        call(handler)

    assert len(calls) == 1


# Sensitive-data handling


def test_translated_transport_error_hides_sensitive_details():
    underlying = f"refused {TOKEN} {CLIENT_SECRET} {URL}"
    handler, _ = responder(
        error=httpx.ConnectError(underlying)
    )

    with pytest.raises(IdentityUnavailable) as excinfo:
        call(handler)

    exc = excinfo.value
    rendered = render(exc)

    assert str(exc) == "unavailable: identity service unavailable"
    assert TOKEN not in rendered
    assert CLIENT_SECRET not in rendered
    assert underlying not in rendered
    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True


def test_invalid_json_error_message_is_not_exposed():
    handler, _ = responder(
        httpx.Response(200, content=b"{not json")
    )

    with pytest.raises(IdentityUnavailable) as excinfo:
        call(handler)

    exc = excinfo.value

    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True
    assert "Expecting" not in render(exc)


def test_response_body_is_not_exposed_on_unusable_active():
    body = {
        "active": "true",
        "token": TOKEN,
        "secret": CLIENT_SECRET,
    }
    handler, _ = responder(
        httpx.Response(200, json=body)
    )

    with pytest.raises(IdentityUnavailable) as excinfo:
        call(handler)

    rendered = render(excinfo.value)

    assert TOKEN not in rendered
    assert CLIENT_SECRET not in rendered


def test_non_200_body_is_not_exposed():
    handler, _ = responder(
        httpx.Response(500, text=f"failure {TOKEN}")
    )

    with pytest.raises(IdentityUnavailable) as excinfo:
        call(handler)

    exc = excinfo.value

    assert TOKEN not in render(exc)
    assert exc.__cause__ is None
    assert exc.__context__ is None


def test_session_not_active_output_is_static():
    handler, _ = responder(
        httpx.Response(
            200,
            json={"active": False, "token": TOKEN},
        )
    )

    with pytest.raises(SessionNotActive) as excinfo:
        call(handler)

    exc = excinfo.value

    assert str(exc) == "revocation: session not active"
    assert TOKEN not in render(exc)
