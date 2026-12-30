"""Typed PEP configuration."""

import os
import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field

REQUIRED_TZ = "Asia/Kolkata"

_FORBIDDEN = re.compile(r"[\s\x00-\x1F\x7F\\]")
_REALM = re.compile(r"[A-Za-z0-9._-]+")
_PORT_PATTERN = re.compile(r"[0-9]{1,5}")


class ConfigurationError(Exception):
    """Raised when required configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Validated and immutable PEP configuration."""

    keycloak_issuer: str
    keycloak_internal_url: str
    keycloak_realm: str
    pep_client_id: str
    lab_device_client_id: str
    web_client_id: str
    web_redirect_uri: str
    opa_url: str
    opa_decision_path: str
    database_host: str
    database_port: int
    database_name: str
    pep_db_user: str
    tz: str

    pep_client_secret: str = field(repr=False)
    lab_device_client_secret: str = field(repr=False)
    pep_db_password: str = field(repr=False)
    lab_device_registry: str = field(repr=False)

    @property
    def jwks_url(self) -> str:
        return self._openid_connect("/certs")

    @property
    def introspection_url(self) -> str:
        return self._openid_connect("/token/introspect")

    @property
    def token_url(self) -> str:
        return self._openid_connect("/token")

    @property
    def authorization_url(self) -> str:
        return self._openid_connect("/auth")

    @property
    def opa_decision_url(self) -> str:
        return self.opa_url + self.opa_decision_path

    def _openid_connect(self, suffix: str) -> str:
        return (
            f"{self.keycloak_internal_url}/realms/{self.keycloak_realm}"
            f"/protocol/openid-connect{suffix}"
        )


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Load and validate PEP settings from the supplied mapping or os.environ."""
    source = os.environ if env is None else env

    # Preserve secret values exactly.
    pep_client_secret = _require_string(source, "PEP_CLIENT_SECRET")
    lab_device_client_secret = _require_string(
        source, "LAB_DEVICE_CLIENT_SECRET"
    )
    pep_db_password = _require_string(source, "PEP_DB_PASSWORD")
    lab_device_registry = _require_string(source, "LAB_DEVICE_REGISTRY")

    return Settings(
        keycloak_issuer=_validate_url(
            _require_string(source, "KEYCLOAK_ISSUER"), "KEYCLOAK_ISSUER"
        ),
        keycloak_internal_url=_validate_base_url(
            _require_string(source, "KEYCLOAK_INTERNAL_URL"),
            "KEYCLOAK_INTERNAL_URL",
        ),
        keycloak_realm=_validate_realm(
            _require_string(source, "KEYCLOAK_REALM"), "KEYCLOAK_REALM"
        ),
        pep_client_id=_require_string(source, "PEP_CLIENT_ID"),
        pep_client_secret=pep_client_secret,
        lab_device_client_id=_require_string(source, "LAB_DEVICE_CLIENT_ID"),
        lab_device_client_secret=lab_device_client_secret,
        web_client_id=_require_string(source, "WEB_CLIENT_ID"),
        web_redirect_uri=_validate_url(
            _require_string(source, "WEB_REDIRECT_URI"), "WEB_REDIRECT_URI"
        ),
        lab_device_registry=lab_device_registry,
        opa_url=_validate_base_url(
            _require_string(source, "OPA_URL"), "OPA_URL"
        ),
        opa_decision_path=_validate_opa_path(
            _require_string(source, "OPA_DECISION_PATH"), "OPA_DECISION_PATH"
        ),
        database_host=_require_string(source, "DATABASE_HOST"),
        database_port=_require_port(source, "DATABASE_PORT"),
        database_name=_require_string(source, "DATABASE_NAME"),
        pep_db_user=_require_string(source, "PEP_DB_USER"),
        pep_db_password=pep_db_password,
        tz=_validate_tz(_require_string(source, "TZ"), "TZ"),
    )


def _require_string(env: Mapping[str, str], name: str) -> str:
    """Return an unchanged string or raise ConfigurationError."""
    value = env.get(name)

    if value is None:
        raise ConfigurationError(f"missing required setting: {name}")
    if not isinstance(value, str):
        raise ConfigurationError(f"{name} must be a string")
    if not value or value.isspace():
        raise ConfigurationError(f"{name} must not be blank")

    return value


def _validate_url(value: str, name: str) -> str:
    if _FORBIDDEN.search(value):
        raise ConfigurationError(f"{name} contains forbidden characters")
    if "?" in value or "#" in value:
        raise ConfigurationError(f"{name} must not contain a query or fragment")

    try:
        parts = urllib.parse.urlsplit(value)
        hostname = parts.hostname
        port = parts.port
        username = parts.username
        password = parts.password
    except ValueError:
        raise ConfigurationError(f"{name} is not a valid URL") from None

    if parts.scheme not in ("http", "https"):
        raise ConfigurationError(f"{name} must use http or https")
    if not hostname:
        raise ConfigurationError(f"{name} must include a host")
    if username is not None or password is not None:
        raise ConfigurationError(f"{name} must not embed credentials")
    if parts.netloc.endswith(":"):
        raise ConfigurationError(f"{name} must not have an empty port")
    if port is not None and not 1 <= port <= 65535:
        raise ConfigurationError(f"{name} has an invalid port")

    return value


def _validate_base_url(value: str, name: str) -> str:
    """Accept only root-level base URLs and remove trailing slashes."""
    validated = _validate_url(value, name)

    try:
        path = urllib.parse.urlsplit(validated).path
    except ValueError:
        raise ConfigurationError(f"{name} is not a valid URL") from None

    if path.strip("/"):
        raise ConfigurationError(f"{name} must not include a path")

    return validated.rstrip("/")


def _validate_realm(value: str, name: str) -> str:
    if _REALM.fullmatch(value) is None or value in (".", ".."):
        raise ConfigurationError(f"{name} must be a single safe path segment")

    return value


def _validate_opa_path(value: str, name: str) -> str:
    if _FORBIDDEN.search(value):
        raise ConfigurationError(f"{name} contains forbidden characters")
    if not value.startswith("/") or value.startswith("//"):
        raise ConfigurationError(
            f"{name} must be an absolute path with exactly one leading slash"
        )
    if "?" in value or "#" in value:
        raise ConfigurationError(f"{name} must not contain a query or fragment")

    return value


def _validate_tz(value: str, name: str) -> str:
    if value != REQUIRED_TZ:
        raise ConfigurationError(f"{name} must be {REQUIRED_TZ}")

    return value


def _require_port(env: Mapping[str, str], name: str) -> int:
    value = _require_string(env, name)

    if _PORT_PATTERN.fullmatch(value) is None:
        raise ConfigurationError(
            f"{name} must be an integer TCP port between 1 and 65535"
        )

    port = int(value)
    if not 1 <= port <= 65535:
        raise ConfigurationError(
            f"{name} must be an integer TCP port between 1 and 65535"
        )

    return port