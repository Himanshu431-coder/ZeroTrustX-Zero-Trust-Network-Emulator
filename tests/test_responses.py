"""Tests for PEP JSON error responses."""

import json

import pytest

from app.api.context import new_request_id
from app.api.responses import deny_response
from app.security.errors import (
    IdentityUnavailable,
    InvalidToken,
    MissingCredential,
    SessionNotActive,
    TokenExpired,
)


REQUEST_ID = "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d"
TOKEN_LIKE = "eyJhbGciOiJSUzI1NiJ9.payload.signature"

CONTRACT_CASES = [
    (400, "csrf validation failed"),
    (401, "missing token"),
    (401, "invalid token"),
    (401, "token expired"),
    (401, "session not active"),
    (403, "no rule grants this action (deny by default)"),
    (403, "untrusted device"),
    (403, "outside access window"),
    (403, "unknown resource or method"),
    (502, "upstream connection error"),
    (503, "identity service unavailable"),
    (503, "policy engine unavailable"),
    (503, "policy evaluation error"),
    (503, "audit storage unavailable"),
    (504, "upstream timeout"),
]


@pytest.mark.parametrize("status,reason", CONTRACT_CASES)
def test_every_contract_status_and_reason(status, reason):
    response = deny_response(
        status=status,
        reason=reason,
        request_id=REQUEST_ID,
    )

    body = json.loads(response.body)

    assert response.status_code == status
    assert body == {
        "verdict": "DENY",
        "reason": reason,
        "request_id": REQUEST_ID,
    }
    assert response.headers["X-Request-ID"] == REQUEST_ID


def test_body_has_exactly_three_contract_fields():
    response = deny_response(
        status=403,
        reason="untrusted device",
        request_id=REQUEST_ID,
    )

    assert set(json.loads(response.body)) == {
        "verdict",
        "reason",
        "request_id",
    }


def test_content_type_is_json():
    response = deny_response(
        status=401,
        reason="missing token",
        request_id=REQUEST_ID,
    )

    assert response.headers["content-type"] == "application/json"


def test_request_id_is_used_verbatim_and_not_regenerated():
    first = deny_response(
        status=403,
        reason="untrusted device",
        request_id=REQUEST_ID,
    )
    second = deny_response(
        status=403,
        reason="untrusted device",
        request_id=REQUEST_ID,
    )

    assert json.loads(first.body)["request_id"] == REQUEST_ID
    assert json.loads(second.body)["request_id"] == REQUEST_ID
    assert first.headers["X-Request-ID"] == REQUEST_ID
    assert second.headers["X-Request-ID"] == REQUEST_ID


@pytest.mark.parametrize(
    "valid_id",
    [
        "0" * 32,
        "f" * 32,
        "0123456789abcdef0123456789abcdef",
    ],
)
def test_valid_lowercase_hex_ids_accepted(valid_id):
    response = deny_response(
        status=401,
        reason="invalid token",
        request_id=valid_id,
    )

    assert json.loads(response.body)["request_id"] == valid_id
    assert response.headers["X-Request-ID"] == valid_id


def test_generated_request_id_is_accepted():
    generated = new_request_id()

    response = deny_response(
        status=401,
        reason="missing token",
        request_id=generated,
    )

    assert json.loads(response.body)["request_id"] == generated
    assert response.headers["X-Request-ID"] == generated


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5",
        "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5dd",
        "3F2A9C1D4E5B6A7F8C9D0E1F2A3B4C5D",
        "3f2a9c1d-4e5b-6a7f-8c9d-0e1f2a3b4c5d",
        "z" * 32,
        REQUEST_ID + "\r\nX-Injected: 1",
        TOKEN_LIKE,
        None,
        12345,
    ],
)
def test_invalid_request_id_rejected(bad_id):
    with pytest.raises(ValueError):
        deny_response(
            status=401,
            reason="missing token",
            request_id=bad_id,
        )


@pytest.mark.parametrize(
    "exc_class",
    [
        MissingCredential,
        InvalidToken,
        TokenExpired,
        SessionNotActive,
        IdentityUnavailable,
    ],
)
def test_response_built_from_security_error_triple(exc_class):
    exc = exc_class()

    response = deny_response(
        status=exc.status,
        reason=exc.reason,
        request_id=REQUEST_ID,
    )

    body = json.loads(response.body)

    assert response.status_code == exc.status
    assert body == {
        "verdict": "DENY",
        "reason": exc.reason,
        "request_id": REQUEST_ID,
    }
    assert "stage" not in body
    assert type(exc).__name__ not in response.body.decode()


def test_response_carries_no_credentials_or_debug_detail():
    response = deny_response(
        status=503,
        reason="policy evaluation error",
        request_id=REQUEST_ID,
    )

    rendered = response.body.decode()
    rendered += "".join(
        f"{key}{value}" for key, value in response.headers.items()
    )

    assert TOKEN_LIKE not in rendered
    assert "Bearer" not in rendered
    assert "Traceback" not in rendered
    assert "stage" not in json.loads(response.body)