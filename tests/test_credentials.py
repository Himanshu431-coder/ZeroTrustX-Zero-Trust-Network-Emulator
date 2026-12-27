"""Tests for PEP credential selection."""

import dataclasses

import pytest

from app.security.credentials import (
    BEARER,
    SESSION,
    CredentialChoice,
    select_credential,
)
from app.security.errors import MissingCredential


VALID_BEARER = "Bearer eyJhbGciOiJSUzI1NiJ9.payload.signature"
TOKEN_ONLY = "eyJhbGciOiJSUzI1NiJ9.payload.signature"


def test_valid_bearer_jwt_is_selected():
    choice = select_credential([VALID_BEARER], None)

    assert choice.mechanism == BEARER
    assert choice.value == TOKEN_ONLY


@pytest.mark.parametrize("scheme", ["bearer", "BEARER", "BeArEr"])
def test_bearer_scheme_is_case_insensitive(scheme):
    choice = select_credential([f"{scheme} token123"], None)

    assert choice.mechanism == BEARER
    assert choice.value == "token123"


def test_multiple_ascii_spaces_between_scheme_and_token():
    choice = select_credential(["Bearer    token123"], None)

    assert choice.mechanism == BEARER
    assert choice.value == "token123"


@pytest.mark.parametrize(
    "header",
    ["  Bearer token123  ", "\tBearer token123\t"],
)
def test_leading_and_trailing_ows_around_field_value(header):
    choice = select_credential([header], None)

    assert choice.mechanism == BEARER
    assert choice.value == "token123"


def test_b64token_alphabet_and_trailing_padding_accepted():
    token = "abc-def_ghi.jkl~mno+/pqr=="
    choice = select_credential([f"Bearer {token}"], None)

    assert choice.mechanism == BEARER
    assert choice.value == token


def test_session_cookie_selected_when_authorization_absent():
    choice = select_credential([], "session-value")

    assert choice.mechanism == SESSION
    assert choice.value == "session-value"


def test_bearer_precedence_over_valid_session_cookie():
    choice = select_credential([VALID_BEARER], "valid-session-cookie")

    assert choice.mechanism == BEARER
    assert choice.value == TOKEN_ONLY
    assert choice.value != "valid-session-cookie"


def test_duplicate_authorization_fields_rejected():
    with pytest.raises(MissingCredential):
        select_credential(
            [VALID_BEARER, "Bearer other"],
            "valid-cookie",
        )


@pytest.mark.parametrize(
    "header",
    [
        "Basic dXNlcjpwYXNz",
        "Digest username=x",
        "Token abc",
    ],
)
def test_non_bearer_schemes_rejected(header):
    with pytest.raises(MissingCredential):
        select_credential([header], None)


@pytest.mark.parametrize(
    "header",
    ["Bearer", "Bearer   ", ""],
)
def test_empty_bearer_credential_rejected(header):
    with pytest.raises(MissingCredential):
        select_credential([header], None)


@pytest.mark.parametrize(
    "header",
    [
        "Bearer\ttoken123",
        "Bearer  \ttoken123",
        "Bearer\nabc",
        "Bearer token\n123",
        "Bearer\rabc",
        "Bearer token\r123",
        "Bearer\r\nabc",
        "Bearer abc\r\ndef",
        "\r\nBearer abc",
        "Bearer abc def",
        "Bearer ab cd",
    ],
)
def test_tab_newline_crlf_and_internal_whitespace_rejected(header):
    with pytest.raises(MissingCredential):
        select_credential([header], None)


@pytest.mark.parametrize(
    "header",
    [
        "Bearer abc,def",
        "Bearer abc:def",
        "Bearer abc;def",
        'Bearer "quoted"',
    ],
)
def test_invalid_token_characters_rejected(header):
    with pytest.raises(MissingCredential):
        select_credential([header], None)


def test_non_bearer_scheme_does_not_fall_back_to_valid_cookie():
    with pytest.raises(MissingCredential):
        select_credential(
            ["Basic xyz"],
            "valid-session-cookie",
        )


@pytest.mark.parametrize(
    "header",
    [
        "Bearer abc,def",
        "Bearer abc def",
        "Bearer abc:def",
    ],
)
def test_malformed_bearer_does_not_fall_back_to_valid_cookie(header):
    with pytest.raises(MissingCredential):
        select_credential([header], "valid-session-cookie")


@pytest.mark.parametrize("cookie", [None, ""])
def test_no_usable_credential(cookie):
    with pytest.raises(MissingCredential):
        select_credential([], cookie)


def test_missing_credential_carries_contract_triple():
    with pytest.raises(MissingCredential) as excinfo:
        select_credential([], None)

    exc = excinfo.value

    assert (exc.status, exc.stage, exc.reason) == (
        401,
        "token",
        "missing token",
    )


def test_credential_choice_is_frozen():
    choice = select_credential([VALID_BEARER], None)

    with pytest.raises(dataclasses.FrozenInstanceError):
        choice.value = "tampered"


def test_credential_value_excluded_from_repr():
    choice = select_credential([VALID_BEARER], None)
    text = repr(choice)

    assert TOKEN_ONLY not in text
    assert BEARER in text


def test_credential_value_excluded_from_str():
    choice = select_credential([], "secret-cookie")

    assert "secret-cookie" not in str(choice)