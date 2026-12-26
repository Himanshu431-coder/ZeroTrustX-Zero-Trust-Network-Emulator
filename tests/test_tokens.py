"""Tests for access-token verification.

Uses generated RSA keys and a mocked JWKS fetch. No external network access.
"""

import json
import threading
import time
import traceback
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient
from jwt.exceptions import (
    InvalidKeyError,
    MissingCryptographyError,
    PyJWKClientConnectionError,
)
from jwt.utils import base64url_encode

from app.security import tokens
from app.security.errors import IdentityUnavailable, InvalidToken, TokenExpired
from app.security.tokens import (
    REQUIRED_CLAIMS,
    _ZtxJWKClient,
    extract_device_trusted,
    extract_roles,
    verify_access_token,
)


ISSUER = "http://localhost:8080/realms/ztx"
AUDIENCE = "ztx-pep"
KID = "test-key-1"
JWKS_URL = "http://jwks.test/realms/ztx/protocol/openid-connect/certs"
NOW = 1_800_000_000
DROP = object()


def make_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def jwk_entry(key, kid, alg="RS256"):
    entry = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    entry.update({"kid": kid, "use": "sig", "alg": alg})
    return entry


def build_token(key, *, kid=KID, alg="RS256", now=None, **claims):
    now = int(time.time()) if now is None else now
    payload = {
        "iss": ISSUER,
        "sub": "alice",
        "aud": AUDIENCE,
        "exp": now + 300,
        "iat": now,
        "preferred_username": "alice",
    }

    for name, value in claims.items():
        if value is DROP:
            payload.pop(name, None)
        else:
            payload[name] = value

    headers = {} if kid is DROP else {"kid": kid}

    if alg == "none":
        return jwt.encode(payload, key=None, algorithm="none", headers=headers)
    if alg == "HS256":
        return jwt.encode(payload, "shared-secret", algorithm=alg, headers=headers)

    return jwt.encode(payload, key, algorithm=alg, headers=headers)


def replace_header(token, header):
    _, payload, signature = token.split(".")
    encoded = base64url_encode(json.dumps(header).encode()).decode()
    return f"{encoded}.{payload}.{signature}"


def build_client(monkeypatch, responder):
    """Mock the base fetch while preserving the client's fetch override."""
    client = _ZtxJWKClient(JWKS_URL)
    calls = {"count": 0}

    def fake_fetch(self):
        calls["count"] += 1
        data = responder()
        self._last_successful_fetch = time.monotonic()
        return data

    monkeypatch.setattr(PyJWKClient, "fetch_data", fake_fetch)
    return client, calls


@pytest.fixture(scope="module")
def key():
    return make_key()


@pytest.fixture
def kit(key, monkeypatch):
    return build_client(
        monkeypatch,
        lambda: {"keys": [jwk_entry(key, KID)]},
    )


@pytest.fixture
def frozen_time(monkeypatch):
    monkeypatch.setattr(tokens.time, "time", lambda: float(NOW))
    return NOW


def verify(client, token):
    return verify_access_token(
        token,
        jwks_client=client,
        issuer=ISSUER,
        audience=AUDIENCE,
    )


# Valid tokens, caching and RSA key length


def test_valid_rs256_token_verifies(key, kit):
    client, calls = kit

    claims = verify(client, build_token(key))

    assert claims["preferred_username"] == "alice"
    assert calls["count"] == 1


def test_matching_rs256_jwk_and_token_accepted(key, kit):
    client, _ = kit

    assert verify(client, build_token(key, alg="RS256"))["sub"] == "alice"


def test_cached_key_reused_without_refetch(key, kit):
    client, calls = kit
    token = build_token(key)

    verify(client, token)
    verify(client, token)

    assert calls["count"] == 1


def test_2048_bit_key_accepted(monkeypatch):
    strong = make_key(2048)
    client, _ = build_client(
        monkeypatch,
        lambda: {"keys": [jwk_entry(strong, KID)]},
    )

    assert verify(client, build_token(strong))["sub"] == "alice"


def test_1024_bit_key_rejected(monkeypatch):
    weak = make_key(1024)
    client, _ = build_client(
        monkeypatch,
        lambda: {"keys": [jwk_entry(weak, "weak")]},
    )

    with pytest.raises(InvalidToken):
        verify(client, build_token(weak, kid="weak"))


def test_jwk_algorithm_mismatch_rejected(key, monkeypatch):
    client, _ = build_client(
        monkeypatch,
        lambda: {"keys": [jwk_entry(key, KID, alg="PS256")]},
    )

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, alg="RS256"))


# Signature and algorithm validation


def test_wrong_signing_key_rejected(key, kit):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(make_key()))


def test_tampered_payload_rejected(key, kit):
    client, _ = kit
    header, _, signature = build_token(key).split(".")
    forged = base64url_encode(json.dumps({"sub": "mallory"}).encode()).decode()

    with pytest.raises(InvalidToken):
        verify(client, f"{header}.{forged}.{signature}")


@pytest.mark.parametrize("alg", ["HS256", "none"])
def test_unsupported_alg_rejected_without_jwks_request(key, kit, alg):
    client, calls = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, alg=alg))

    assert calls["count"] == 0


def test_missing_alg_rejected_without_jwks_request(key, kit):
    client, calls = kit
    token = replace_header(build_token(key), {"kid": KID, "typ": "JWT"})

    with pytest.raises(InvalidToken):
        verify(client, token)

    assert calls["count"] == 0


def test_invalid_key_error_mapped_to_invalid_token(key, kit, monkeypatch):
    client, _ = kit

    def boom(*args, **kwargs):
        raise InvalidKeyError("key material rejected")

    monkeypatch.setattr(tokens.jwt, "decode", boom)

    with pytest.raises(InvalidToken):
        verify(client, build_token(key))


def test_missing_cryptography_maps_identity_unavailable(key, kit, monkeypatch):
    client, _ = kit

    def boom(token):
        raise MissingCryptographyError(
            "RS256 requires the cryptography package"
        )

    monkeypatch.setattr(client, "get_signing_key_from_jwt", boom)

    with pytest.raises(IdentityUnavailable) as excinfo:
        verify(client, build_token(key))

    assert excinfo.value.__cause__ is None


# Issuer, audience and claims


def test_wrong_issuer_rejected(key, kit):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(
            client,
            build_token(key, iss="http://evil.example/realms/ztx"),
        )


def test_audience_without_ztx_pep_rejected(key, kit):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, aud="account"))


def test_extra_audiences_with_ztx_pep_accepted(key, kit):
    client, _ = kit
    claims = verify(client, build_token(key, aud=["account", AUDIENCE]))

    assert AUDIENCE in claims["aud"]


def test_non_string_sub_rejected(key, kit):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, sub=42))


def test_empty_string_sub_permitted(key, kit):
    client, _ = kit

    assert verify(client, build_token(key, sub=""))["sub"] == ""


def test_non_string_jti_rejected(key, kit):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, jti=123))


def test_jti_absent_or_string_accepted(key, kit):
    client, _ = kit

    assert verify(client, build_token(key))["preferred_username"] == "alice"
    assert verify(client, build_token(key, jti="abc"))["jti"] == "abc"


@pytest.mark.parametrize("missing", REQUIRED_CLAIMS)
def test_missing_required_claim_rejected(key, kit, missing):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, **{missing: DROP}))


@pytest.mark.parametrize("username", ["", 123, None])
def test_bad_preferred_username_rejected(key, kit, username):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, preferred_username=username))


# Time claims and leeway


@pytest.mark.parametrize(
    "offset,accepted",
    [(-29, True), (-30, False), (-31, False)],
)
def test_expiration_boundary(key, kit, frozen_time, offset, accepted):
    client, _ = kit
    token = build_token(
        key,
        now=frozen_time,
        exp=frozen_time + offset,
    )

    if accepted:
        assert verify(client, token)["sub"] == "alice"
    else:
        with pytest.raises(TokenExpired):
            verify(client, token)


@pytest.mark.parametrize(
    "offset,accepted",
    [(29, True), (30, True), (31, False)],
)
def test_not_before_boundary(key, kit, frozen_time, offset, accepted):
    client, _ = kit
    token = build_token(
        key,
        now=frozen_time,
        nbf=frozen_time + offset,
    )

    if accepted:
        assert verify(client, token)["sub"] == "alice"
    else:
        with pytest.raises(InvalidToken):
            verify(client, token)


def test_token_without_nbf_accepted(key, kit, frozen_time):
    client, _ = kit

    assert verify(
        client,
        build_token(key, now=frozen_time),
    )["sub"] == "alice"


def test_future_iat_accepted_for_access_token(key, kit, frozen_time):
    client, _ = kit
    token = build_token(
        key,
        now=frozen_time,
        iat=frozen_time + 3600,
    )

    assert verify(client, token)["sub"] == "alice"


# NumericDate validation


@pytest.mark.parametrize("claim", ["exp", "iat", "nbf"])
@pytest.mark.parametrize("bad", [True, False, "1800000300", None])
def test_non_numeric_time_claims_rejected(
    key, kit, frozen_time, claim, bad
):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(
            client,
            build_token(key, now=frozen_time, **{claim: bad}),
        )


@pytest.mark.parametrize(
    "bad",
    [float("nan"), float("inf"), float("-inf")],
)
def test_non_finite_exp_rejected(key, kit, frozen_time, bad):
    client, _ = kit

    with pytest.raises(InvalidToken):
        verify(client, build_token(key, now=frozen_time, exp=bad))


def test_float_numeric_dates_accepted(key, kit, frozen_time):
    client, _ = kit
    token = build_token(
        key,
        now=frozen_time,
        exp=frozen_time + 300.5,
        iat=float(frozen_time),
    )

    assert verify(client, token)["sub"] == "alice"


def test_huge_integer_exp_accepted_without_overflow(key, kit, frozen_time):
    client, _ = kit

    assert verify(
        client,
        build_token(key, now=frozen_time, exp=10**309),
    )["sub"] == "alice"


# Key ID and malformed tokens


@pytest.mark.parametrize("kid", [DROP, "", 123])
def test_bad_kid_rejected_without_jwks_request(key, kit, kid):
    client, calls = kit
    token = build_token(key)

    header = {"alg": "RS256", "typ": "JWT"}

    if kid is not DROP:
        header["kid"] = kid

    token = replace_header(token, header)

    with pytest.raises(InvalidToken):
        verify(client, token)

    assert calls["count"] == 0


@pytest.mark.parametrize("bad", ["notajwt", "abc.def", "abc.def.ghi"])
def test_malformed_jwt_rejected_without_jwks_request(kit, bad):
    client, calls = kit

    with pytest.raises(InvalidToken):
        verify(client, bad)

    assert calls["count"] == 0


def test_malformed_header_json_rejected_without_jwks_request(key, kit):
    client, calls = kit
    _, payload, signature = build_token(key).split(".")
    broken = base64url_encode(b"{not json").decode()

    with pytest.raises(InvalidToken):
        verify(client, f"{broken}.{payload}.{signature}")

    assert calls["count"] == 0


# JWKS cooldown and key rotation


def test_unknown_kid_within_cooldown_rejected_without_fetch(key, kit):
    client, calls = kit
    verify(client, build_token(key))

    assert calls["count"] == 1
    assert time.monotonic() - client._last_successful_fetch < 30

    with pytest.raises(InvalidToken):
        verify(client, build_token(make_key(), kid="unknown"))

    assert calls["count"] == 1


def test_unknown_kid_after_cooldown_refreshes_and_recovers(
    key, monkeypatch
):
    rotated = make_key()
    source = {"jwks": {"keys": [jwk_entry(key, KID)]}}
    client, calls = build_client(monkeypatch, lambda: source["jwks"])

    verify(client, build_token(key))
    assert calls["count"] == 1

    source["jwks"] = {
        "keys": [
            jwk_entry(key, KID),
            jwk_entry(rotated, "rotated"),
        ]
    }
    client._last_successful_fetch = time.monotonic() - 31.0

    selected = client.resolve_signing_key(
        build_token(rotated, kid="rotated")
    )

    assert selected.key_id == "rotated"
    assert calls["count"] == 2


def test_unknown_kid_still_absent_after_refresh_rejected(key, kit):
    client, calls = kit
    verify(client, build_token(key))

    assert calls["count"] == 1
    client._last_successful_fetch = time.monotonic() - 31.0

    with pytest.raises(InvalidToken):
        verify(client, build_token(make_key(), kid="never-published"))

    assert calls["count"] == 2


# JWKS availability and malformed responses


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(
            PyJWKClientConnectionError("connection refused"),
            id="network",
        ),
        pytest.param(
            json.JSONDecodeError("bad", "doc", 0),
            id="malformed-json",
        ),
        pytest.param(
            UnicodeDecodeError(
                "utf-8", b"\xff", 0, 1, "invalid start byte"
            ),
            id="invalid-encoding",
        ),
    ],
)
def test_jwks_fetch_failures_map_identity_unavailable(
    key, monkeypatch, failure
):
    def responder():
        raise failure

    client, _ = build_client(monkeypatch, responder)

    with pytest.raises(IdentityUnavailable):
        verify(client, build_token(key))


def test_non_object_jwks_maps_identity_unavailable(key, monkeypatch):
    client, _ = build_client(monkeypatch, lambda: [1, 2, 3])

    with pytest.raises(IdentityUnavailable):
        verify(client, build_token(key))


@pytest.mark.parametrize(
    "jwks",
    [
        pytest.param({"keys": []}, id="empty-key-set"),
        pytest.param(
            {"keys": [{"kty": "nope", "kid": "broken"}]},
            id="unusable-keys",
        ),
    ],
)
def test_unusable_jwks_maps_identity_unavailable(
    key, monkeypatch, jwks
):
    client, _ = build_client(monkeypatch, lambda: jwks)

    with pytest.raises(IdentityUnavailable):
        verify(client, build_token(key))


# Roles and device trust


def test_absent_realm_access_yields_empty_roles(key, kit):
    client, _ = kit

    assert extract_roles(verify(client, build_token(key))) == []


def test_absent_roles_yields_empty_list(key, kit):
    client, _ = kit

    assert extract_roles(
        verify(client, build_token(key, realm_access={}))
    ) == []


def test_valid_roles_extracted(key, kit):
    client, _ = kit
    claims = verify(
        client,
        build_token(
            key,
            realm_access={"roles": ["service_a_user"]},
        ),
    )

    assert extract_roles(claims) == ["service_a_user"]


@pytest.mark.parametrize(
    "realm_access",
    [None, "text", 42, ["list"]],
)
def test_present_non_dict_realm_access_rejected(
    key, kit, realm_access
):
    client, _ = kit
    claims = verify(
        client,
        build_token(key, realm_access=realm_access),
    )

    with pytest.raises(InvalidToken):
        extract_roles(claims)


@pytest.mark.parametrize(
    "roles",
    [None, "text", 42, {"a": 1}, [1], ["ok", 2]],
)
def test_present_bad_roles_rejected(key, kit, roles):
    client, _ = kit
    claims = verify(
        client,
        build_token(key, realm_access={"roles": roles}),
    )

    with pytest.raises(InvalidToken):
        extract_roles(claims)


@pytest.mark.parametrize(
    "value",
    [DROP, None, False, "true", 1, 0, [], {}],
)
def test_device_trusted_false_for_absent_or_non_boolean(
    key, kit, value
):
    client, _ = kit
    claims = verify(
        client,
        build_token(key, device_trusted=value),
    )

    assert extract_device_trusted(claims) is False


def test_device_trusted_true_only_for_boolean_true(key, kit):
    client, _ = kit
    claims = verify(client, build_token(key, device_trusted=True))

    assert extract_device_trusted(claims) is True


# Sensitive-data handling


def test_mapped_exception_and_chain_hide_sensitive_input(key, kit):
    client, _ = kit
    token = build_token(make_key())

    with pytest.raises(InvalidToken) as excinfo:
        verify(client, token)

    exc = excinfo.value
    rendered = "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    )

    assert token not in rendered
    assert str(exc) == "token: invalid token"
    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True


def test_availability_exception_and_chain_hide_sensitive_input(
    key, monkeypatch
):
    def responder():
        raise PyJWKClientConnectionError("connection refused")

    client, calls = build_client(monkeypatch, responder)
    token = build_token(key)

    with pytest.raises(IdentityUnavailable) as excinfo:
        verify(client, token)

    exc = excinfo.value
    rendered = "".join(
        traceback.format_exception(type(exc), exc, exc.__traceback__)
    )

    assert str(exc) == "unavailable: identity service unavailable"
    assert token not in str(exc)
    assert JWKS_URL not in str(exc)
    assert token not in rendered
    assert JWKS_URL not in rendered
    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True
    assert calls["count"] == 1


# Concurrent key selection


def test_classification_lock_serialises_key_selection(key, kit):
    client, calls = kit
    verify(client, build_token(key))

    assert calls["count"] == 1
    assert time.monotonic() - client._last_successful_fetch < 30

    bad_token = build_token(make_key(), kid="unknown")
    acquired = threading.Event()
    release = threading.Event()

    def hold():
        with client._lock:
            acquired.set()
            release.wait(timeout=5)

    holder = threading.Thread(target=hold)
    holder.start()
    assert acquired.wait(timeout=5)

    results = []

    def worker():
        try:
            client.resolve_signing_key(bad_token)
            results.append("no-error")
        except InvalidToken:
            results.append("invalid")
        except IdentityUnavailable:
            results.append("unavailable")

    workers = [threading.Thread(target=worker) for _ in range(4)]

    for worker_thread in workers:
        worker_thread.start()

    time.sleep(0.2)
    assert results == []

    release.set()

    for thread in workers + [holder]:
        thread.join(timeout=5)

    assert results == ["invalid"] * 4
    assert calls["count"] == 1
