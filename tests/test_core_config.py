"""Tests for PEP configuration loading"""

import dataclasses
import os
import pathlib
import subprocess
import sys

import pytest

from app.core.config import (
    REQUIRED_TZ,
    ConfigurationError,
    Settings,
    load_settings,
)

PEP_SECRET = "lab-pep-secret"
DEVICE_SECRET = "lab-device-secret"
DB_PASSWORD = "lab-db-password"
REGISTRY_VALUE = "opaque-registry-material"

VALID_ENV = {
    "KEYCLOAK_ISSUER": "http://localhost:8080/realms/ztx",
    "KEYCLOAK_INTERNAL_URL": "http://keycloak:8080",
    "KEYCLOAK_REALM": "ztx",
    "PEP_CLIENT_ID": "ztx-pep",
    "PEP_CLIENT_SECRET": PEP_SECRET,
    "LAB_DEVICE_CLIENT_ID": "ztx-lab-device",
    "LAB_DEVICE_CLIENT_SECRET": DEVICE_SECRET,
    "WEB_CLIENT_ID": "ztx-web",
    "WEB_REDIRECT_URI": "http://127.0.0.1:8090/callback",
    "LAB_DEVICE_REGISTRY": REGISTRY_VALUE,
    "OPA_URL": "http://opa:8181",
    "OPA_DECISION_PATH": "/v1/data/ztx/authz/decision",
    "DATABASE_HOST": "postgres",
    "DATABASE_PORT": "5432",
    "DATABASE_NAME": "ztx",
    "PEP_DB_USER": "pep_writer",
    "PEP_DB_PASSWORD": DB_PASSWORD,
    "TZ": REQUIRED_TZ,
}

REQUIRED_NAMES = sorted(VALID_ENV)
SECRET_VALUES = (PEP_SECRET, DEVICE_SECRET, DB_PASSWORD, REGISTRY_VALUE)

URL_NAMES = (
    "KEYCLOAK_ISSUER",
    "KEYCLOAK_INTERNAL_URL",
    "OPA_URL",
    "WEB_REDIRECT_URI",
)
BASE_URL_NAMES = ("KEYCLOAK_INTERNAL_URL", "OPA_URL")

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1] / "backend"


def env_without(name):
    return {key: value for key, value in VALID_ENV.items() if key != name}


def env_with(name, value):
    return {**VALID_ENV, name: value}


# Successful loading

def test_valid_environment_loads():
    settings = load_settings(VALID_ENV)

    assert isinstance(settings, Settings)
    assert settings.keycloak_issuer == "http://localhost:8080/realms/ztx"
    assert settings.keycloak_internal_url == "http://keycloak:8080"
    assert settings.keycloak_realm == "ztx"
    assert settings.pep_client_id == "ztx-pep"
    assert settings.web_client_id == "ztx-web"
    assert settings.web_redirect_uri == "http://127.0.0.1:8090/callback"
    assert settings.database_host == "postgres"
    assert settings.database_port == 5432
    assert settings.database_name == "ztx"
    assert settings.pep_db_user == "pep_writer"
    assert settings.tz == REQUIRED_TZ


def test_database_port_is_an_int():
    assert isinstance(load_settings(VALID_ENV).database_port, int)


# Derived endpoints

def test_derived_keycloak_endpoints():
    settings = load_settings(VALID_ENV)
    base = "http://keycloak:8080/realms/ztx/protocol/openid-connect"

    assert settings.jwks_url == base + "/certs"
    assert settings.introspection_url == base + "/token/introspect"
    assert settings.token_url == base + "/token"
    assert settings.authorization_url == base + "/auth"


def test_opa_decision_url_is_joined():
    settings = load_settings(VALID_ENV)

    assert (
        settings.opa_decision_url
        == "http://opa:8181/v1/data/ztx/authz/decision"
    )


def test_base_url_trailing_slashes_do_not_duplicate_slashes():
    settings = load_settings(
        {
            **VALID_ENV,
            "KEYCLOAK_INTERNAL_URL": "http://keycloak:8080/",
            "OPA_URL": "http://opa:8181///",
        }
    )

    assert settings.keycloak_internal_url == "http://keycloak:8080"
    assert settings.opa_url == "http://opa:8181"
    assert "//" not in settings.jwks_url[len("http://"):]
    assert (
        settings.opa_decision_url
        == "http://opa:8181/v1/data/ztx/authz/decision"
    )


@pytest.mark.parametrize("name", BASE_URL_NAMES)
@pytest.mark.parametrize("slashes", ["", "/", "//", "/////"])
def test_root_only_base_urls_are_accepted_and_normalised(name, slashes):
    settings = load_settings(env_with(name, "http://host:8080" + slashes))

    assert getattr(settings, name.lower()) == "http://host:8080"


def test_derived_endpoints_use_internal_url_not_issuer():
    settings = load_settings(VALID_ENV)

    assert "localhost" in settings.keycloak_issuer
    assert "localhost" not in settings.jwks_url
    assert "localhost" not in settings.introspection_url


def test_issuer_is_preserved_exactly_without_normalisation():
    issuer = "http://localhost:8080/realms/ztx/"
    settings = load_settings(env_with("KEYCLOAK_ISSUER", issuer))

    assert settings.keycloak_issuer == issuer


# Realm and timezone

def test_keycloak_realm_is_required():
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_without("KEYCLOAK_REALM"))

    assert "KEYCLOAK_REALM" in str(excinfo.value)


@pytest.mark.parametrize(
    "realm",
    ["ztx", "zt-lab", "lab_realm", "Realm1", "zt.lab"],
)
def test_safe_realm_names_are_accepted(realm):
    assert load_settings(
        env_with("KEYCLOAK_REALM", realm)
    ).keycloak_realm == realm


@pytest.mark.parametrize(
    "realm",
    [
        "zt/lab",
        "/ztx",
        "ztx/",
        "zt lab",
        "zt\\lab",
        "ztx?x",
        "ztx#f",
        "%2F",
        "ztx%2F",
        "ztx%5C",
        "ztx%2e%2e",
        ".",
        "..",
        "ztx\x00",
        "ztx@evil",
        "ztx:8080",
    ],
)
def test_unsafe_realm_segments_are_rejected(realm):
    with pytest.raises(ConfigurationError):
        load_settings(env_with("KEYCLOAK_REALM", realm))


def test_tz_is_required():
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_without("TZ"))

    assert "TZ" in str(excinfo.value)


def test_tz_asia_kolkata_is_accepted():
    assert load_settings(env_with("TZ", REQUIRED_TZ)).tz == REQUIRED_TZ


@pytest.mark.parametrize(
    "value",
    ["UTC", "Asia/Calcutta", "asia/kolkata", " Asia/Kolkata", "Asia/Kolkata ", "IST"],
)
def test_other_timezones_are_rejected(value):
    with pytest.raises(ConfigurationError):
        load_settings(env_with("TZ", value))


# Device registry and excluded registration token

@pytest.mark.parametrize(
    "value",
    [
        "opaque-registry-material",
        "a" * 64,
        "hash-one,hash-two",
        '{"devices": ["one"]}',
        "registry.json",
        "short",
    ],
)
def test_registry_is_an_opaque_nonblank_string(value):
    settings = load_settings(env_with("LAB_DEVICE_REGISTRY", value))

    assert settings.lab_device_registry == value


def test_registration_token_is_not_required():
    assert "LAB_DEVICE_REGISTRATION_TOKEN" not in VALID_ENV
    load_settings(VALID_ENV)


def test_registration_token_is_never_loaded():
    settings = load_settings(
        env_with("LAB_DEVICE_REGISTRATION_TOKEN", "raw-token-must-not-load")
    )
    field_names = {item.name for item in dataclasses.fields(Settings)}
    rendered = repr(settings) + str(dataclasses.asdict(settings))

    assert "lab_device_registration_token" not in field_names
    assert "raw-token-must-not-load" not in rendered


# Secrets

def test_secrets_are_preserved_exactly():
    settings = load_settings(VALID_ENV)

    assert settings.pep_client_secret == PEP_SECRET
    assert settings.lab_device_client_secret == DEVICE_SECRET
    assert settings.pep_db_password == DB_PASSWORD
    assert settings.lab_device_registry == REGISTRY_VALUE


def test_padded_nonblank_secret_is_preserved_exactly():
    settings = load_settings(
        env_with("PEP_CLIENT_SECRET", "  padded secret  ")
    )

    assert settings.pep_client_secret == "  padded secret  "


def test_secrets_are_hidden_from_repr():
    rendered = repr(load_settings(VALID_ENV))

    for secret in SECRET_VALUES:
        assert secret not in rendered

    assert "ztx-pep" in rendered


# Missing, blank and non-string values

@pytest.mark.parametrize("name", REQUIRED_NAMES)
def test_missing_variable_is_rejected(name):
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_without(name))

    assert name in str(excinfo.value)


@pytest.mark.parametrize("name", REQUIRED_NAMES)
@pytest.mark.parametrize("blank", ["", "    ", "\t\n"])
def test_blank_variable_is_rejected(name, blank):
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_with(name, blank))

    assert name in str(excinfo.value)


@pytest.mark.parametrize(
    "name",
    ["PEP_CLIENT_ID", "PEP_CLIENT_SECRET", "DATABASE_PORT", "TZ"],
)
@pytest.mark.parametrize(
    "value",
    [12345, True, ["leak"], {"k": "leak"}, 5432.0],
)
def test_non_string_values_are_rejected_without_exposure(name, value):
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_with(name, value))

    message = str(excinfo.value)
    assert name in message
    assert "leak" not in message
    assert "12345" not in message


def test_empty_environment_is_rejected():
    with pytest.raises(ConfigurationError):
        load_settings({})


# URL validation

@pytest.mark.parametrize("name", URL_NAMES)
@pytest.mark.parametrize(
    "value",
    [
        "http://host:0",
        "http://host:65536",
        "http://host:99999",
        "http://host:abc",
        "http://host:-1",
        "http://host:8080x",
        "http://host:",
        "https://host:",
        "http://[::1]:",
        "http://[::1",
        "http://host\\path",
        "http://host?",
        "http://host#",
        "http://host?q=1",
        "http://host#frag",
        "http://user:pass@host",
        "http://host/pa th",
        "http://host/pa\tth",
        "http://host/pa\x00th",
        "ftp://host",
        "http://",
        "host:8080",
    ],
)
def test_invalid_urls_are_rejected(name, value):
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_with(name, value))

    assert value not in str(excinfo.value)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("KEYCLOAK_INTERNAL_URL", "https://keycloak:8443"),
        ("KEYCLOAK_INTERNAL_URL", "https://keycloak:8443/"),
        ("OPA_URL", "https://opa:9181"),
        ("KEYCLOAK_ISSUER", "https://idp.example/realms/ztx"),
        ("WEB_REDIRECT_URI", "https://127.0.0.1:8443/callback"),
    ],
)
def test_https_urls_are_accepted(name, value):
    load_settings(env_with(name, value))


@pytest.mark.parametrize("name", BASE_URL_NAMES)
@pytest.mark.parametrize(
    "path",
    ["/realms/ztx", "/v1/data", "/a/b", "//evil.example"],
)
def test_base_urls_with_real_paths_are_rejected(name, path):
    with pytest.raises(ConfigurationError):
        load_settings(env_with(name, "http://host:8080" + path))


@pytest.mark.parametrize("name", URL_NAMES)
def test_empty_url_port_is_rejected_with_safe_message(name):
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_with(name, "http://leak-host:"))

    assert "leak-host" not in str(excinfo.value)


# OPA decision path

@pytest.mark.parametrize(
    "value",
    [
        "v1/data/ztx/authz/decision",
        "//v1/data",
        "/v1\\data",
        "/v1/data path",
        "/v1/data\t",
        "/v1/data\x00",
        "/v1/data?",
        "/v1/data#",
        "/v1/data?q=1",
        "/v1/data#frag",
    ],
)
def test_invalid_opa_paths_are_rejected(value):
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_with("OPA_DECISION_PATH", value))

    assert value not in str(excinfo.value)


# Database port

@pytest.mark.parametrize("value", ["1", "5432", "65535"])
def test_valid_database_ports_are_accepted(value):
    assert load_settings(
        env_with("DATABASE_PORT", value)
    ).database_port == int(value)


@pytest.mark.parametrize(
    "value",
    [
        "0",
        "65536",
        "99999",
        "999999",
        "123456",
        "-1",
        "abc",
        "5432.0",
        "+5432",
        " 5432",
        "1e3",
        "\u0665\u0664\u0663\u0662",
    ],
)
def test_invalid_database_ports_are_rejected(value):
    with pytest.raises(ConfigurationError):
        load_settings(env_with("DATABASE_PORT", value))


def test_six_digit_port_is_rejected_before_conversion():
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_with("DATABASE_PORT", "999999"))

    assert "DATABASE_PORT" in str(excinfo.value)


# Error messages must not expose supplied values

@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("KEYCLOAK_INTERNAL_URL", "http://leak-user:leak-pass@host:8080"),
        ("KEYCLOAK_INTERNAL_URL", "http://host:0"),
        ("KEYCLOAK_INTERNAL_URL", "http://leak-host:"),
        ("OPA_URL", "http://host:8181/leak-path"),
        ("WEB_REDIRECT_URI", "ftp://leak.example/callback"),
        ("OPA_DECISION_PATH", "relative/leak"),
        ("DATABASE_PORT", "not-a-leak-port"),
        ("TZ", "Leak/Zone"),
        ("KEYCLOAK_REALM", "leak/realm"),
        ("KEYCLOAK_REALM", "leak%2F"),
    ],
)
def test_error_messages_never_echo_supplied_values(name, value):
    with pytest.raises(ConfigurationError) as excinfo:
        load_settings(env_with(name, value))

    assert "leak" not in str(excinfo.value).lower()


# Environment handling

def test_load_settings_uses_os_environ_when_no_mapping_given(monkeypatch):
    for name, value in VALID_ENV.items():
        monkeypatch.setenv(name, value)

    settings = load_settings()

    assert settings.pep_client_id == "ztx-pep"
    assert settings.keycloak_realm == "ztx"
    assert settings.database_name == "ztx"


def test_custom_mapping_does_not_modify_process_environment():
    before = dict(os.environ)
    settings = load_settings(
        {**VALID_ENV, "DATABASE_NAME": "custom-ztx"}
    )

    assert settings.database_name == "custom-ztx"
    assert dict(os.environ) == before


def test_fresh_subprocess_import_succeeds_without_configuration():
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in REQUIRED_NAMES
    }
    env["PYTHONPATH"] = (
        str(BACKEND_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    )

    code = (
        "import app.core.config as c\n"
        "try:\n"
        "    c.load_settings()\n"
        "except c.ConfigurationError:\n"
        "    print('CONFIG_ERROR_AS_EXPECTED')\n"
    )

    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
    )

    assert result.returncode == 0, result.stderr
    assert "CONFIG_ERROR_AS_EXPECTED" in result.stdout


# Immutability and infrastructure boundaries

def test_settings_is_immutable():
    settings = load_settings(VALID_ENV)

    with pytest.raises(dataclasses.FrozenInstanceError):
        settings.database_port = 1

    with pytest.raises(dataclasses.FrozenInstanceError):
        settings.pep_db_password = "changed"


@pytest.mark.parametrize(
    "ignored",
    [
        "GRAFANA_DB_PASSWORD",
        "POSTGRES_PASSWORD",
        "KEYCLOAK_ADMIN_PASSWORD",
        "GRAFANA_DB_USER",
        "KEYCLOAK_ADMIN",
    ],
)
def test_infrastructure_variables_are_ignored(ignored):
    settings = load_settings(
        {**VALID_ENV, ignored: "must-not-load"}
    )
    rendered = repr(settings) + str(dataclasses.asdict(settings))

    assert not hasattr(settings, ignored.lower())
    assert "must-not-load" not in rendered