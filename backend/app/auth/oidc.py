"""Authorization-code exchange and ID-token validation for both OIDC clients."""

import hmac
import math
import time
from dataclasses import dataclass, field
from typing import Protocol

import httpx
import jwt
from jwt.exceptions import InvalidKeyError, InvalidTokenError, MissingRequiredClaimError

from app.security.errors import IdentityUnavailable, InvalidToken

from .pkce import generate_code_challenge

MAX_LEEWAY_SECONDS = 30
_AVAILABILITY_STATUSES = frozenset({429, 500, 502, 503, 504})
_CLAIM_ERRORS = {
    "iss": "invalid_issuer",
    "sub": "invalid_subject",
    "aud": "invalid_audience",
    "exp": "invalid_expiry",
    "iat": "invalid_issued_at",
    "nonce": "invalid_nonce",
}
REQUIRED_ID_CLAIMS = tuple(_CLAIM_ERRORS)

# Check claim types and values after signature verification to avoid coercion.
_DECODE_OPTIONS = {
    "require": list(REQUIRED_ID_CLAIMS),
    "verify_signature": True,
    "enforce_minimum_key_length": True,
    "verify_exp": False,
    "verify_iat": False,
    "verify_nbf": False,
    "verify_aud": False,
    "verify_iss": False,
    "verify_sub": False,
    "verify_jti": False,
}


class OIDCError(Exception):
    def __init__(self, detail: str) -> None:
        super().__init__("login transaction invalid")
        self.detail = detail


@dataclass(frozen=True)
class TokenPair:
    """Exchanged tokens still require verification."""

    access_token: str = field(repr=False)
    id_token: str = field(repr=False)


class SigningKeyResolver(Protocol):
    def resolve_signing_key(self, token: str) -> jwt.PyJWK: ...


def _nonblank(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


async def exchange_authorization_code(
    http: httpx.AsyncClient,
    *,
    token_url: str,
    client_id: str,
    client_secret: str | None,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    timeout_seconds: float,
    confidential: bool,
) -> TokenPair:
    """Exchange a code once using the configured client mode and callback URI."""
    if not all(map(_nonblank, (token_url, client_id, code, redirect_uri))):
        raise OIDCError("token_exchange_rejected")
    if type(confidential) is not bool:
        raise OIDCError("token_exchange_rejected")
    if confidential and not _nonblank(client_secret):
        raise OIDCError("token_exchange_rejected")
    if not confidential and client_secret is not None:
        raise OIDCError("token_exchange_rejected")

    try:
        generate_code_challenge(code_verifier)  # Reuse AUTH-2 verifier validation.
    except ValueError:
        raise OIDCError("token_exchange_rejected") from None

    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
    auth = None
    if confidential:
        auth = (client_id, client_secret)
    else:
        form["client_id"] = client_id

    try:
        request = httpx.Request("POST", token_url, data=form)
        request.extensions["timeout"] = httpx.Timeout(timeout_seconds).as_dict()
        response = await http.send(request, auth=auth, follow_redirects=False)
    except UnicodeEncodeError:
        raise OIDCError("token_exchange_rejected") from None
    except (httpx.RequestError, httpx.InvalidURL):
        raise IdentityUnavailable() from None

    if response.status_code in _AVAILABILITY_STATUSES:
        raise IdentityUnavailable()
    if response.status_code != 200:
        raise OIDCError("token_exchange_rejected")

    try:
        body = response.json()
    except (ValueError, RecursionError):
        raise OIDCError("token_response_invalid") from None
    if not isinstance(body, dict) or "error" in body:
        raise OIDCError("token_response_invalid")
    if not _nonblank(body.get("access_token")) or not _nonblank(body.get("id_token")):
        raise OIDCError("token_response_invalid")
    return TokenPair(body["access_token"], body["id_token"])


def verify_id_token(
    token: str,
    *,
    jwks_client: SigningKeyResolver,
    issuer: str,
    client_id: str,
    expected_nonce: str,
    leeway_seconds: int = MAX_LEEWAY_SECONDS,
) -> dict:
    """Verify a login ID token synchronously using the shared JWKS resolver."""
    if type(leeway_seconds) is not int or not 0 <= leeway_seconds <= MAX_LEEWAY_SECONDS:
        raise ValueError("invalid ID token leeway")
    if not _nonblank(issuer) or not _nonblank(client_id):
        raise ValueError("invalid ID token verification arguments")
    if not _nonblank(expected_nonce):
        raise OIDCError("invalid_nonce")
    if not _nonblank(token) or not token.isascii():
        raise OIDCError("invalid_signature")

    try:
        key = jwks_client.resolve_signing_key(token)
        if key.algorithm_name != "RS256" or key.Algorithm.check_key_length(key.key):
            raise OIDCError("invalid_signature")
        claims = jwt.decode(token, key, algorithms=["RS256"], options=_DECODE_OPTIONS)
    except MissingRequiredClaimError as exc:
        raise OIDCError(_CLAIM_ERRORS.get(exc.claim, "invalid_signature")) from None
    except (InvalidToken, InvalidKeyError, InvalidTokenError, RecursionError):
        raise OIDCError("invalid_signature") from None

    if claims["iss"] != issuer:
        raise OIDCError("invalid_issuer")
    if claims["aud"] not in (client_id, [client_id]):
        raise OIDCError("invalid_audience")
    if "azp" in claims and claims["azp"] != client_id:
        raise OIDCError("invalid_azp")
    if not _nonblank(claims["sub"]):
        raise OIDCError("invalid_subject")

    _check_time_claims(claims, leeway_seconds)
    nonce = claims["nonce"]
    if not _nonblank(nonce):
        raise OIDCError("invalid_nonce")
    try:
        if not hmac.compare_digest(nonce.encode(), expected_nonce.encode()):
            raise OIDCError("invalid_nonce")
    except UnicodeEncodeError:
        raise OIDCError("invalid_nonce") from None
    return claims


def _numeric_date(value: object) -> bool:
    return type(value) is int or (isinstance(value, float) and math.isfinite(value))


def _check_time_claims(claims: dict, skew: int) -> None:
    now = time.time()
    if not _numeric_date(claims["exp"]) or claims["exp"] <= now - skew:
        raise OIDCError("invalid_expiry")
    if not _numeric_date(claims["iat"]) or claims["iat"] > now + skew:
        raise OIDCError("invalid_issued_at")
    if "nbf" in claims and (not _numeric_date(claims["nbf"]) or claims["nbf"] > now + skew):
        raise OIDCError("invalid_not_before")
