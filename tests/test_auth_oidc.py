"""OIDC exchange and ID-token tests with local keys and mocked HTTP."""

import asyncio
import base64
import dataclasses
import json
from types import SimpleNamespace
import time
import traceback
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient, api_jws
from jwt.warnings import InsecureKeyLengthWarning
from jwt.exceptions import PyJWKClientConnectionError

import app.auth as auth
from app.auth import oidc
from app.auth.oidc import (
    MAX_LEEWAY_SECONDS,
    OIDCError,
    TokenPair,
    exchange_authorization_code,
    verify_id_token,
)
from app.auth.pkce import generate_code_challenge
from app.security.errors import IdentityUnavailable
from app.security.tokens import build_jwks_client

ISSUER = "http://localhost:8080/realms/ztx"
INTERNAL_ISSUER = "http://keycloak:8080/realms/ztx"
TOKEN_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/token"
JWKS_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/certs"
KID = "test-key-1"
NOW = 1_800_000_000
NONCE = "synthetic-nonce-value"
CODE = "synthetic-authorization-code"
VERIFIER = "v" * 43
SECRET = "synthetic-client-secret"
TRUSTED_CLIENT = "ztx-lab-device"
PUBLIC_CLIENT = "ztx-web"
TRUSTED_REDIRECT = "http://localhost:8000/auth/callback"
PUBLIC_REDIRECT = "http://127.0.0.1:8090/callback"
HMAC_SECRET = "h" * 64
DROP = object()

EXCHANGE_DEFAULTS = {
    "token_url": TOKEN_URL,
    "client_id": TRUSTED_CLIENT,
    "client_secret": SECRET,
    "code": CODE,
    "redirect_uri": TRUSTED_REDIRECT,
    "code_verifier": VERIFIER,
    "timeout_seconds": 2.0,
    "confidential": True,
}


def make_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def jwk_entry(key, kid=KID, alg="RS256"):
    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    entry.update({"kid": kid, "use": "sig", "alg": alg})
    return entry


@pytest.fixture(scope="module")
def key():
    return make_key()


@pytest.fixture
def jwks(key, monkeypatch):
    return make_jwks_client(monkeypatch, lambda: {"keys": [jwk_entry(key)]})


def make_jwks_client(monkeypatch, responder):
    client = build_jwks_client(
        JWKS_URL, timeout_seconds=2, lifespan_seconds=300, cooldown_seconds=30
    )

    def fake_fetch(self):
        data = responder()
        self._last_successful_fetch = time.monotonic()
        return data

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)
    return client


@pytest.fixture(autouse=True)
def frozen_time(monkeypatch):
    monkeypatch.setattr(oidc, "time", SimpleNamespace(time=lambda: float(NOW)))


def make_id_token(key, *, client_id=TRUSTED_CLIENT, kid=KID, alg="RS256", now=NOW, **claims):
    payload = {
        "iss": ISSUER,
        "sub": "alice-id",
        "aud": client_id,
        "exp": now + 300,
        "iat": now,
        "nonce": NONCE,
    }
    for name, value in claims.items():
        if value is DROP:
            payload.pop(name, None)
        else:
            payload[name] = value
    headers = {} if kid is DROP else {"kid": kid}
    # PyJWT checks issuer types at encode time. Sign the malformed JSON as JWS.
    if "iss" in payload and not isinstance(payload["iss"], str):
        return api_jws.encode(json.dumps(payload).encode(), key, algorithm=alg, headers=headers)
    if alg == "none":
        return jwt.encode(payload, key=None, algorithm="none", headers=headers)
    if alg == "HS256":
        return jwt.encode(payload, HMAC_SECRET, algorithm="HS256", headers=headers)
    return jwt.encode(payload, key, algorithm=alg, headers=headers)


def verify(client, token, *, client_id=TRUSTED_CLIENT, expected_nonce=NONCE, leeway_seconds=30):
    return verify_id_token(
        token,
        jwks_client=client,
        issuer=ISSUER,
        client_id=client_id,
        expected_nonce=expected_nonce,
        leeway_seconds=leeway_seconds,
    )


def expect_oidc(client, token, detail, **kwargs):
    with pytest.raises(OIDCError) as excinfo:
        verify(client, token, **kwargs)
    assert excinfo.value.detail == detail
    assert str(excinfo.value) == "login transaction invalid"
    return excinfo.value


def recorder(response=None, error=None):
    calls = []

    def handler(request):
        calls.append(request)
        if error is not None:
            raise error
        return response

    return handler, calls


def token_response(**extra):
    body = {"access_token": "synthetic-access", "id_token": "synthetic-id"}
    body.update(extra)
    return httpx.Response(200, json=body)


def exchange(handler, *, client_kwargs=None, **overrides):
    kwargs = {**EXCHANGE_DEFAULTS, **overrides}

    async def scenario():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport, **(client_kwargs or {})) as client:
            return await exchange_authorization_code(client, **kwargs)

    return asyncio.run(scenario())


def expect_exchange_error(handler, error_type, detail=None, **overrides):
    with pytest.raises(error_type) as excinfo:
        exchange(handler, **overrides)
    if detail is not None:
        assert excinfo.value.detail == detail
    return excinfo.value


def test_confidential_request_shape():
    handler, calls = recorder(token_response())
    pair = exchange(handler)
    assert isinstance(pair, TokenPair)
    request = calls[0]
    assert request.method == "POST"
    assert str(request.url) == TOKEN_URL
    assert request.headers["content-type"] == "application/x-www-form-urlencoded"
    form = parse_qs(request.content.decode())
    assert form == {
        "grant_type": ["authorization_code"],
        "code": [CODE],
        "redirect_uri": [TRUSTED_REDIRECT],
        "code_verifier": [VERIFIER],
    }


def test_confidential_uses_basic_authentication_once():
    handler, calls = recorder(token_response())
    exchange(handler)
    request = calls[0]
    scheme, _, encoded = request.headers["authorization"].partition(" ")
    assert scheme == "Basic"
    assert base64.b64decode(encoded).decode() == f"{TRUSTED_CLIENT}:{SECRET}"
    body = request.content.decode()
    assert "client_secret" not in body
    assert SECRET not in body
    assert body.count(TRUSTED_CLIENT) == 0


def test_exchange_sends_exactly_one_request():
    handler, calls = recorder(token_response())
    exchange(handler)
    assert len(calls) == 1


def test_exchange_timeout_is_propagated():
    handler, calls = recorder(token_response())
    exchange(handler)
    timeout = calls[0].extensions["timeout"]
    assert set(timeout) == {"connect", "read", "write", "pool"}
    assert set(timeout.values()) == {2.0}


def test_returned_pair_carries_only_the_two_tokens():
    handler, _ = recorder(token_response(refresh_token="discarded", expires_in=300))
    pair = exchange(handler)
    assert pair.access_token == "synthetic-access"
    assert pair.id_token == "synthetic-id"
    assert {f.name for f in dataclasses.fields(pair)} == {"access_token", "id_token"}


def test_public_request_sends_client_id_and_no_secret():
    handler, calls = recorder(token_response())
    exchange(
        handler,
        confidential=False,
        client_id=PUBLIC_CLIENT,
        client_secret=None,
        redirect_uri=PUBLIC_REDIRECT,
    )
    request = calls[0]
    form = parse_qs(request.content.decode())
    assert form["client_id"] == [PUBLIC_CLIENT]
    assert form["redirect_uri"] == [PUBLIC_REDIRECT]
    assert form["code_verifier"] == [VERIFIER]
    assert "authorization" not in request.headers
    assert "client_secret" not in request.content.decode()


def test_public_exchange_rejects_a_supplied_secret():
    handler, calls = recorder(token_response())
    expect_exchange_error(
        handler, OIDCError, "token_exchange_rejected",
        confidential=False, client_id=PUBLIC_CLIENT, client_secret=SECRET,
    )
    assert calls == []


def test_shared_client_configuration_is_not_inherited():
    handler, calls = recorder(token_response())
    exchange(
        handler,
        confidential=False,
        client_id=PUBLIC_CLIENT,
        client_secret=None,
        client_kwargs={
            "headers": {"Authorization": "Bearer inherited", "X-Custom": "leak"},
            "cookies": {"ztx_session": "inherited"},
            "auth": ("other", "other-secret"),
            "params": {"leak": "1"},
            "timeout": 30.0,
        },
    )
    request = calls[0]
    assert "authorization" not in request.headers
    assert "cookie" not in request.headers
    assert "x-custom" not in request.headers
    assert request.url.query == b""
    assert set(request.extensions["timeout"].values()) == {2.0}


def test_redirects_are_not_followed():
    handler, calls = recorder(httpx.Response(302, headers={"location": TOKEN_URL}))
    expect_exchange_error(
        handler, OIDCError, "token_exchange_rejected",
        client_kwargs={"follow_redirects": True},
    )
    assert len(calls) == 1


def test_supplied_client_stays_open():
    handler, calls = recorder(token_response())

    async def scenario():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            first = await exchange_authorization_code(client, **EXCHANGE_DEFAULTS)
            assert not client.is_closed
            second = await exchange_authorization_code(client, **EXCHANGE_DEFAULTS)
            assert not client.is_closed
            return first, second

    first, second = asyncio.run(scenario())
    assert first.access_token == second.access_token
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
                exchange_authorization_code(client, **EXCHANGE_DEFAULTS)
            )
            await asyncio.wait_for(started.wait(), timeout=2.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=2.0)

    asyncio.run(scenario())


@pytest.mark.parametrize("field", ["token_url", "client_id", "code", "redirect_uri"])
@pytest.mark.parametrize("value", [None, "", "   ", 42, []])
def test_invalid_exchange_arguments_are_rejected(field, value):
    handler, calls = recorder(token_response())
    expect_exchange_error(
        handler, OIDCError, "token_exchange_rejected", **{field: value}
    )
    assert calls == []


@pytest.mark.parametrize("secret", [None, "", "   ", 42])
def test_confidential_exchange_requires_a_secret(secret):
    handler, calls = recorder(token_response())
    expect_exchange_error(
        handler, OIDCError, "token_exchange_rejected", client_secret=secret
    )
    assert calls == []


@pytest.mark.parametrize("verifier", [None, "", "short", "a" * 42, "a" * 129, 42, "x" * 43 + "!"])
def test_invalid_pkce_verifier_is_rejected(verifier):
    handler, calls = recorder(token_response())
    expect_exchange_error(
        handler, OIDCError, "token_exchange_rejected", code_verifier=verifier
    )
    assert calls == []


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("refused"),
        httpx.ConnectTimeout("connect"),
        httpx.ReadTimeout("read"),
        httpx.WriteTimeout("write"),
        httpx.PoolTimeout("pool"),
        httpx.InvalidURL("bad url"),
        httpx.RemoteProtocolError("protocol"),
    ],
)
def test_transport_failures_are_identity_unavailable(error):
    handler, calls = recorder(error=error)
    exc = expect_exchange_error(handler, IdentityUnavailable)
    assert str(exc) == "unavailable: identity service unavailable"
    assert len(calls) == 1


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
def test_availability_statuses_are_identity_unavailable(status):
    handler, _ = recorder(httpx.Response(status, json={"error": "temporarily_unavailable"}))
    expect_exchange_error(handler, IdentityUnavailable)


@pytest.mark.parametrize("status", [301, 302, 307, 400, 401, 403, 404])
def test_other_non_200_statuses_are_exchange_rejected(status):
    handler, _ = recorder(httpx.Response(status, json={"error": "invalid_grant"}))
    expect_exchange_error(handler, OIDCError, "token_exchange_rejected")


@pytest.mark.parametrize("raw", [b"{not json", b"", b"\xff\xfe", b"null", b"[1]", b'"text"', b"42"])
def test_unusable_200_bodies_are_response_invalid(raw):
    handler, _ = recorder(httpx.Response(200, content=raw))
    expect_exchange_error(handler, OIDCError, "token_response_invalid")


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"access_token": "a"},
        {"id_token": "i"},
        {"access_token": None, "id_token": "i"},
        {"access_token": "a", "id_token": None},
        {"access_token": 1, "id_token": "i"},
        {"access_token": "a", "id_token": 2},
        {"access_token": "", "id_token": "i"},
        {"access_token": "a", "id_token": "   "},
        {"access_token": [], "id_token": {}},
        {"error": "invalid_grant"},
        {"error": "invalid_grant", "access_token": "a", "id_token": "i"},
    ],
)
def test_invalid_token_fields_are_response_invalid(body):
    handler, _ = recorder(httpx.Response(200, json=body))
    expect_exchange_error(handler, OIDCError, "token_response_invalid")


def test_no_retry_after_a_rejected_exchange():
    handler, calls = recorder(httpx.Response(400, json={"error": "invalid_grant"}))
    expect_exchange_error(handler, OIDCError, "token_exchange_rejected")
    assert len(calls) == 1


@pytest.mark.parametrize("client_id", [TRUSTED_CLIENT, PUBLIC_CLIENT])
def test_valid_id_token_with_string_audience(key, jwks, client_id):
    claims = verify(jwks, make_id_token(key, client_id=client_id), client_id=client_id)
    assert claims["sub"] == "alice-id"
    assert claims["nonce"] == NONCE
    assert "preferred_username" not in claims


@pytest.mark.parametrize("client_id", [TRUSTED_CLIENT, PUBLIC_CLIENT])
def test_valid_id_token_with_single_element_audience(key, jwks, client_id):
    token = make_id_token(key, client_id=client_id, aud=[client_id])
    assert verify(jwks, token, client_id=client_id)["aud"] == [client_id]


@pytest.mark.parametrize("client_id", [TRUSTED_CLIENT, PUBLIC_CLIENT])
def test_matching_optional_azp_is_accepted(key, jwks, client_id):
    token = make_id_token(key, client_id=client_id, azp=client_id)
    assert verify(jwks, token, client_id=client_id)["azp"] == client_id


def test_fractional_numeric_dates_are_accepted(key, jwks):
    token = make_id_token(key, exp=NOW + 300.5, iat=float(NOW))
    assert verify(jwks, token)["sub"] == "alice-id"


def test_existing_jwks_factory_produces_a_usable_client(key, monkeypatch):
    client = make_jwks_client(monkeypatch, lambda: {"keys": [jwk_entry(key)]})
    assert hasattr(client, "resolve_signing_key")
    assert verify(client, make_id_token(key))["iss"] == ISSUER


def test_tampered_signature_is_rejected(key, jwks):
    header, payload, signature = make_id_token(key).split(".")
    forged = base64.urlsafe_b64encode(b'{"sub":"mallory"}').decode().rstrip("=")
    expect_oidc(jwks, f"{header}.{forged}.{signature}", "invalid_signature")


def test_wrong_signing_key_is_rejected(key, jwks):
    expect_oidc(jwks, make_id_token(make_key()), "invalid_signature")


def test_unknown_kid_is_rejected(key, jwks):
    expect_oidc(jwks, make_id_token(key, kid="unknown-kid"), "invalid_signature")


@pytest.mark.parametrize("kid", [DROP, "", 123])
def test_missing_or_invalid_kid_is_rejected(key, jwks, kid):
    if isinstance(kid, int):
        # PyJWT rejects non-string kid during encoding. Exercise header rejection directly.
        _, payload, signature = make_id_token(key).split(".")
        raw = json.dumps({"alg": "RS256", "kid": kid}).encode()
        header = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        token = f"{header}.{payload}.{signature}"
    else:
        token = make_id_token(key, kid=kid)
    expect_oidc(jwks, token, "invalid_signature")


@pytest.mark.parametrize("alg", ["HS256", "none"])
def test_unsupported_algorithms_are_rejected(key, jwks, alg):
    expect_oidc(jwks, make_id_token(key, alg=alg), "invalid_signature")


def test_jwk_algorithm_mismatch_is_rejected(key, monkeypatch):
    client = make_jwks_client(
        monkeypatch, lambda: {"keys": [jwk_entry(key, alg="PS256")]}
    )
    expect_oidc(client, make_id_token(key), "invalid_signature")


def test_rsa_key_below_minimum_is_rejected(monkeypatch):
    weak = make_key(1024)
    client = make_jwks_client(monkeypatch, lambda: {"keys": [jwk_entry(weak, "weak")]})
    with pytest.warns(InsecureKeyLengthWarning):
        token = make_id_token(weak, kid="weak")
    expect_oidc(client, token, "invalid_signature")


def test_jwks_outage_is_identity_unavailable(key, monkeypatch):
    def responder():
        raise PyJWKClientConnectionError("connection refused")

    client = make_jwks_client(monkeypatch, responder)
    with pytest.raises(IdentityUnavailable):
        verify(client, make_id_token(key))


@pytest.mark.parametrize("raw", ["notajwt", "abc.def", "abc.def.ghi"])
def test_malformed_tokens_are_rejected(jwks, raw):
    expect_oidc(jwks, raw, "invalid_signature")


@pytest.mark.parametrize("issuer", [DROP, INTERNAL_ISSUER, ISSUER + "/", "http://evil/realms/ztx", 42, None])
def test_invalid_issuer_is_rejected(key, jwks, issuer):
    expect_oidc(jwks, make_id_token(key, iss=issuer), "invalid_issuer")


@pytest.mark.parametrize(
    "audience",
    [
        DROP, "", "ztx-pep", "ztx-web", [], ["ztx-pep"],
        [TRUSTED_CLIENT, "ztx-pep"], [TRUSTED_CLIENT, "account"],
        [TRUSTED_CLIENT, PUBLIC_CLIENT], [TRUSTED_CLIENT, TRUSTED_CLIENT],
        [42], [None], 42, None, True, {"aud": TRUSTED_CLIENT},
    ],
)
def test_invalid_audience_is_rejected(key, jwks, audience):
    expect_oidc(jwks, make_id_token(key, aud=audience), "invalid_audience")


@pytest.mark.parametrize("azp", ["ztx-pep", "", None, 42, []])
def test_invalid_azp_is_rejected(key, jwks, azp):
    expect_oidc(jwks, make_id_token(key, azp=azp), "invalid_azp")


def test_matching_azp_cannot_rescue_an_extra_audience(key, jwks):
    token = make_id_token(key, aud=[TRUSTED_CLIENT, "ztx-pep"], azp=TRUSTED_CLIENT)
    expect_oidc(jwks, token, "invalid_audience")


@pytest.mark.parametrize("sub", [DROP, "", "   ", None, 42, [], {}])
def test_invalid_subject_is_rejected(key, jwks, sub):
    expect_oidc(jwks, make_id_token(key, sub=sub), "invalid_subject")


@pytest.mark.parametrize(
    "claim,detail",
    [
        ("exp", "invalid_expiry"),
        ("iat", "invalid_issued_at"),
        ("nonce", "invalid_nonce"),
        ("iss", "invalid_issuer"),
        ("aud", "invalid_audience"),
        ("sub", "invalid_subject"),
    ],
)
def test_missing_required_claim_is_rejected(key, jwks, claim, detail):
    expect_oidc(jwks, make_id_token(key, **{claim: DROP}), detail)


def test_preferred_username_is_not_required(key, jwks):
    token = make_id_token(key)
    assert "preferred_username" not in verify(jwks, token)


@pytest.mark.parametrize("claim,detail", [("exp", "invalid_expiry"), ("iat", "invalid_issued_at")])
@pytest.mark.parametrize("value", [True, False, "1800000300", None, [], {}, float("nan"), float("inf"), float("-inf")])
def test_non_numeric_dates_are_rejected(key, jwks, claim, detail, value):
    expect_oidc(jwks, make_id_token(key, **{claim: value}), detail)


@pytest.mark.parametrize("claim,offset,detail", [
    ("exp", -29, None), ("exp", -30, "invalid_expiry"), ("exp", -31, "invalid_expiry"),
    ("iat", 29, None), ("iat", 30, None), ("iat", 31, "invalid_issued_at"),
    ("nbf", 30, None), ("nbf", 31, "invalid_not_before"),
])
def test_time_boundaries(key, jwks, claim, offset, detail):
    token = make_id_token(key, **{claim: NOW + offset})
    if detail:
        expect_oidc(jwks, token, detail)
    else:
        assert verify(jwks, token)["sub"] == "alice-id"


def test_zero_leeway_expiry_and_issued_at(key, jwks):
    assert verify(jwks, make_id_token(key, exp=NOW + 1, iat=NOW), leeway_seconds=0)
    expect_oidc(jwks, make_id_token(key, exp=NOW), "invalid_expiry", leeway_seconds=0)
    expect_oidc(jwks, make_id_token(key, iat=NOW + 1), "invalid_issued_at", leeway_seconds=0)


@pytest.mark.parametrize("value", ["1800000000", True, None, []])
def test_malformed_optional_nbf_is_rejected(key, jwks, value):
    expect_oidc(jwks, make_id_token(key, nbf=value), "invalid_not_before")


@pytest.mark.parametrize("leeway", [-1, 31, True, 1.5, "30", None])
def test_invalid_leeway_argument_is_rejected(key, jwks, leeway):
    with pytest.raises(ValueError):
        verify(jwks, make_id_token(key), leeway_seconds=leeway)


def test_maximum_leeway_constant():
    assert MAX_LEEWAY_SECONDS == 30


@pytest.mark.parametrize(
    "nonce",
    [DROP, "", "   ", "wrong-nonce", NONCE.upper(), " " + NONCE, NONCE + " ", None, 42, [], {}],
)
def test_invalid_nonce_is_rejected(key, jwks, nonce):
    expect_oidc(jwks, make_id_token(key, nonce=nonce), "invalid_nonce")


def test_malformed_unicode_nonce_is_rejected(key, jwks):
    expect_oidc(jwks, make_id_token(key, nonce="\ud800"), "invalid_nonce")


@pytest.mark.parametrize("expected", [None, "", "   ", 42, []])
def test_invalid_expected_nonce_is_rejected(key, jwks, expected):
    expect_oidc(jwks, make_id_token(key), "invalid_nonce", expected_nonce=expected)


def test_nonce_from_another_transaction_is_rejected(key, jwks):
    expect_oidc(jwks, make_id_token(key), "invalid_nonce", expected_nonce="other-nonce")


def test_token_pair_hides_tokens_and_is_immutable():
    handler, _ = recorder(token_response(refresh_token="refresh-secret"))
    pair = exchange(handler)
    rendered = f"{pair!r} {pair}"
    assert "synthetic-access" not in rendered
    assert "synthetic-id" not in rendered
    assert "refresh-secret" not in rendered
    with pytest.raises(dataclasses.FrozenInstanceError):
        pair.access_token = "changed"


def test_exchange_error_hides_response_details():
    handler, _ = recorder(
        httpx.Response(400, json={"error": "invalid_grant", "error_description": SECRET})
    )
    with pytest.raises(OIDCError) as excinfo:
        exchange(handler)
    exc = excinfo.value
    rendered = "".join(traceback.format_exception(exc))
    assert SECRET not in rendered
    assert "invalid_grant" not in rendered
    assert exc.__cause__ is None and exc.__context__ is None


def test_id_token_error_hides_token_and_nonce(key, jwks):
    token = make_id_token(key, nonce="wrong-nonce")
    with pytest.raises(OIDCError) as excinfo:
        verify(jwks, token)
    exc = excinfo.value
    rendered = "".join(traceback.format_exception(exc))
    rendered += f"{exc!r} {exc.args}"
    assert token not in rendered
    assert NONCE not in rendered
    assert "wrong-nonce" not in rendered


def test_no_output_or_logging(key, jwks, capsys, caplog):
    handler, _ = recorder(token_response())
    exchange(handler)
    verify(jwks, make_id_token(key))
    with pytest.raises(OIDCError):
        verify(jwks, make_id_token(key, nonce="bad"))
    assert capsys.readouterr() == ("", "")
    assert caplog.records == []


@pytest.mark.parametrize(
    "name",
    [
        "DeviceEntry", "DeviceRegistry", "DeviceRegistryError",
        "is_registered_device", "parse_device_registry",
        "PKCE_METHOD", "generate_code_challenge", "generate_code_verifier",
        "LOGIN_TRANSACTION_TTL_SECONDS", "LoginStart", "LoginTransaction",
        "LoginTransactionError", "LoginTransactionStore",
        "SESSION_MAX_AGE_SECONDS", "BrowserSession", "SessionStart",
        "SessionError", "CSRFError", "SessionStore", "requires_csrf", "validate_csrf",
        "OIDCError", "TokenPair", "exchange_authorization_code", "verify_id_token",
    ],
)
def test_public_names_are_exported(name):
    assert name in auth.__all__
    assert hasattr(auth, name)


def test_consumed_transaction_supplies_verifier_and_nonce(key, jwks):
    transactions = auth.LoginTransactionStore()
    start = transactions.start()
    transaction = transactions.consume(
        correlation_cookie=start.correlation_cookie, state=start.state
    )
    assert generate_code_challenge(transaction.code_verifier) == start.code_challenge

    token = make_id_token(key, nonce=transaction.nonce)
    handler, calls = recorder(httpx.Response(200, json={
        "access_token": "synthetic-access", "id_token": token,
    }))
    pair = exchange(handler, code_verifier=transaction.code_verifier)
    form = parse_qs(calls[0].content.decode())
    assert form["code_verifier"] == [transaction.code_verifier]
    claims = verify(jwks, pair.id_token, expected_nonce=transaction.nonce)
    assert claims["nonce"] == transaction.nonce


def test_failed_id_token_validation_stops_before_session_creation(key, jwks, monkeypatch):
    from unittest.mock import Mock

    create = Mock()
    monkeypatch.setattr(auth.SessionStore, "create", create)
    handler, _ = recorder(token_response(id_token=make_id_token(key, nonce="wrong-nonce")))
    pair = exchange(handler)
    expect_oidc(jwks, pair.id_token, "invalid_nonce")
    create.assert_not_called()


@pytest.mark.parametrize("mode", [None, 0, 1, "false"])
def test_client_mode_must_be_boolean(mode):
    handler, calls = recorder(token_response())
    expect_exchange_error(handler, OIDCError, "token_exchange_rejected",
                          confidential=mode, client_secret=SECRET if mode else None)
    assert calls == []


def test_transport_exception_is_sanitized():
    handler, _ = recorder(error=httpx.ConnectError(SECRET))
    error = expect_exchange_error(handler, IdentityUnavailable)
    assert error.__suppress_context__
    assert SECRET not in "".join(traceback.format_exception(error))


def test_public_client_rejects_extra_audience(key, jwks):
    token = make_id_token(key, aud=[PUBLIC_CLIENT, "ztx-pep"], azp=PUBLIC_CLIENT)
    expect_oidc(jwks, token, "invalid_audience", client_id=PUBLIC_CLIENT)
