"""Access-token verification for the PEP. Verifies RS256 tokens against Keycloak JWKS, validates claims and NumericDate
values, and classifies JWKS failures."""

import json
import math
import threading
import time

import jwt
from jwt import PyJWKClient
from jwt.exceptions import (
    ExpiredSignatureError,
    InvalidKeyError,
    InvalidTokenError,
    MissingCryptographyError,
    PyJWKClientConnectionError,
    PyJWKClientError,
    PyJWKSetError,
)

from app.security.errors import IdentityUnavailable, InvalidToken, TokenExpired

LEEWAY_SECONDS = 30
REQUIRED_CLAIMS = ["iss", "sub", "aud", "exp", "iat", "preferred_username"]

DECODE_OPTIONS = {
    "require": REQUIRED_CLAIMS,
    "verify_signature": True,
    "verify_exp": False,
    "verify_nbf": False,
    "verify_iat": False,
    "verify_aud": True,
    "verify_iss": True,
    "verify_sub": True,
    "verify_jti": True,
    "strict_aud": False,
    "enforce_minimum_key_length": True,
}


def _precheck_header(token: str) -> None:
    """Reject malformed tokens and unsupported headers before a JWKS fetch."""
    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError:
        raise InvalidToken() from None

    if header.get("alg") != "RS256":
        raise InvalidToken()

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise InvalidToken()


def _is_numeric_date(value: object) -> bool:
    """Accept finite integers and floats, but reject booleans."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


class _ZtxJWKClient(PyJWKClient):
    """JWKS client with locking for reliable error classification."""

    def __init__(
        self,
        jwks_url: str,
        *,
        timeout_seconds: float = 2,
        lifespan_seconds: float = 300,
        cooldown_seconds: float = 30,
    ) -> None:
        super().__init__(
            jwks_url,
            cache_keys=False,
            cache_jwk_set=True,
            lifespan=lifespan_seconds,
            timeout=timeout_seconds,
            cooldown_duration=cooldown_seconds,
        )
        self._lock = threading.Lock()
        self._fetch_phase: str | None = None
        self._signing_key_count: int | None = None

    def fetch_data(self):
        self._fetch_phase = None
        try:
            return super().fetch_data()
        except PyJWKClientConnectionError:
            self._fetch_phase = "network"
            raise
        except json.JSONDecodeError:
            self._fetch_phase = "malformed_json"
            raise
        except UnicodeDecodeError:
            self._fetch_phase = "invalid_encoding"
            raise
        except PyJWKClientError:
            self._fetch_phase = "non_object_json"
            raise

    def get_signing_keys(self, refresh: bool = False):
        try:
            keys = super().get_signing_keys(refresh=refresh)
        except PyJWKClientError:
            if self._fetch_phase is None:
                self._signing_key_count = 0
            raise

        self._signing_key_count = len(keys)
        return keys

    def resolve_signing_key(self, token: str):
        """Select a signing key and classify failures under one lock."""
        with self._lock:
            self._fetch_phase = None
            self._signing_key_count = None
            _precheck_header(token)

            try:
                return self.get_signing_key_from_jwt(token)
            except (
                PyJWKClientConnectionError,
                json.JSONDecodeError,
                UnicodeDecodeError,
                PyJWKSetError,
                MissingCryptographyError,
            ):
                raise IdentityUnavailable() from None
            except InvalidKeyError:
                raise InvalidToken() from None
            except PyJWKClientError:
                raise self._classify_key_error() from None

    def _classify_key_error(self):
        if self._fetch_phase is not None or not self._signing_key_count:
            return IdentityUnavailable()
        return InvalidToken()


def build_jwks_client(
    jwks_url: str,
    *,
    timeout_seconds: float,
    lifespan_seconds: float,
    cooldown_seconds: float,
) -> _ZtxJWKClient:
    """Build the configured JWKS client once during application startup."""
    return _ZtxJWKClient(
        jwks_url,
        timeout_seconds=timeout_seconds,
        lifespan_seconds=lifespan_seconds,
        cooldown_seconds=cooldown_seconds,
    )


def verify_access_token(
    token: str,
    *,
    jwks_client: _ZtxJWKClient,
    issuer: str,
    audience: str,
    leeway_seconds: int,
) -> dict:
    """Verify an access token and return its claims."""
    signing_key = jwks_client.resolve_signing_key(token)

    if signing_key.algorithm_name != "RS256":
        raise InvalidToken()

    key_length_warning = signing_key.Algorithm.check_key_length(signing_key.key)
    if key_length_warning:
        raise InvalidToken()

    try:
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=audience,
            issuer=issuer,
            leeway=leeway_seconds,
            options=DECODE_OPTIONS,
        )
    except ExpiredSignatureError:
        raise TokenExpired() from None
    except (InvalidKeyError, InvalidTokenError):
        raise InvalidToken() from None

    _check_claim_types(claims)
    _check_time_claims(claims, leeway_seconds)
    return claims


def _check_claim_types(claims: dict) -> None:
    if not isinstance(claims["sub"], str):
        raise InvalidToken()

    username = claims["preferred_username"]
    if not isinstance(username, str) or not username:
        raise InvalidToken()

    for name in ("exp", "iat"):
        if not _is_numeric_date(claims[name]):
            raise InvalidToken()

    if "nbf" in claims and not _is_numeric_date(claims["nbf"]):
        raise InvalidToken()


def _check_time_claims(claims: dict, leeway_seconds: int) -> None:
    now = time.time()

    if claims["exp"] <= now - leeway_seconds:
        raise TokenExpired()

    if "nbf" in claims and now < claims["nbf"] - leeway_seconds:
        raise InvalidToken()


def extract_roles(claims: dict) -> list[str]:
    """Return verified roles. Missing roles mean an empty list."""
    if "realm_access" not in claims:
        return []

    realm_access = claims["realm_access"]
    if not isinstance(realm_access, dict):
        raise InvalidToken()

    if "roles" not in realm_access:
        return []

    roles = realm_access["roles"]
    if not isinstance(roles, list) or any(
        not isinstance(role, str) for role in roles
    ):
        raise InvalidToken()

    return roles


def extract_device_trusted(claims: dict) -> bool:
    """Return true only for the actual JSON boolean true."""
    return claims.get("device_trusted") is True