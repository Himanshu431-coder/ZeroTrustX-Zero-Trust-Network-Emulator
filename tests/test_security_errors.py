"""Tests for the app.security exception hierarchy."""

import pytest

from app.security.errors import (
    IdentityUnavailable,
    InvalidToken,
    MissingCredential,
    SecurityError,
    SessionNotActive,
    TokenExpired,
)


CONTRACT_TRIPLES = [
    (MissingCredential, 401, "token", "missing token"),
    (InvalidToken, 401, "token", "invalid token"),
    (TokenExpired, 401, "token", "token expired"),
    (SessionNotActive, 401, "revocation", "session not active"),
    (IdentityUnavailable, 503, "unavailable", "identity service unavailable"),
]


@pytest.mark.parametrize(
    "exc_class,status,stage,reason",
    CONTRACT_TRIPLES,
)
def test_exception_carries_contract_triple(exc_class, status, stage, reason):
    exc = exc_class()

    assert exc.status == status
    assert exc.stage == stage
    assert exc.reason == reason


@pytest.mark.parametrize(
    "exc_class,status,stage,reason",
    CONTRACT_TRIPLES,
)
def test_message_is_static_and_predictable(exc_class, status, stage, reason):
    expected = f"{stage}: {reason}"

    assert str(exc_class()) == expected
    assert str(exc_class()) == expected


@pytest.mark.parametrize(
    "exc_class,status,stage,reason",
    CONTRACT_TRIPLES,
)
def test_args_contain_only_the_static_message(exc_class, status, stage, reason):
    assert exc_class().args == (f"{stage}: {reason}",)


@pytest.mark.parametrize(
    "exc_class,status,stage,reason",
    CONTRACT_TRIPLES,
)
def test_constructor_rejects_arguments(exc_class, status, stage, reason):
    with pytest.raises(TypeError):
        exc_class("client-supplied secret")


@pytest.mark.parametrize(
    "exc_class,status,stage,reason",
    CONTRACT_TRIPLES,
)
def test_every_failure_is_a_security_error(exc_class, status, stage, reason):
    assert isinstance(exc_class(), SecurityError)


def test_representation_contains_no_secret_material():
    exc = InvalidToken()
    text = f"{exc!r} {exc} {exc.args}"

    assert "eyJ" not in text
    assert "secret" not in text
    assert "Bearer" not in text