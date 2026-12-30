"""Device registry and login eligibility tests using synthetic credentials."""

import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import traceback
from pathlib import Path
from unittest.mock import patch

import pytest

from app.auth import (
    DeviceEntry,
    DeviceRegistry,
    DeviceRegistryError,
    is_registered_device,
    parse_device_registry,
)
from app.auth import devices

TOKEN_A = "synthetic-registration-token-a"
TOKEN_B = "synthetic-registration-token-b"
HASH_A = hashlib.sha256(TOKEN_A.encode("utf-8")).hexdigest()
HASH_B = hashlib.sha256(TOKEN_B.encode("utf-8")).hexdigest()
DEVICE_A = "lab-host-01"
DEVICE_B = "lab-host-02"
REGISTERED_AT = "2026-12-18T09:00:00Z"

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"


def entry(**changes):
    return {
        "device_id": DEVICE_A,
        "token_hash": HASH_A,
        "status": "active",
        "registered_at": REGISTERED_AT,
        **changes,
    }


def registry_json(*entries):
    return json.dumps(entries)


def parse(*entries):
    return parse_device_registry(registry_json(*entries))


def eligible(registry, device_id=DEVICE_A, registration_token=TOKEN_A):
    return is_registered_device(
        registry, device_id=device_id, registration_token=registration_token
    )


def test_single_valid_device_parses():
    registry = parse(entry())
    assert isinstance(registry, DeviceRegistry)
    assert set(registry.entries) == {DEVICE_A}
    assert registry.entries[DEVICE_A].status == "active"
    assert registry.entries[DEVICE_A].registered_at == REGISTERED_AT


def test_multiple_devices_parse_independently():
    registry = parse(entry(), entry(device_id=DEVICE_B, token_hash=HASH_B))
    assert set(registry.entries) == {DEVICE_A, DEVICE_B}
    assert eligible(registry) is True
    assert eligible(registry, device_id=DEVICE_B, registration_token=TOKEN_B) is True


def test_active_and_revoked_entries_coexist():
    registry = parse(entry(), entry(device_id=DEVICE_B, token_hash=HASH_B, status="revoked"))
    assert eligible(registry) is True
    assert eligible(registry, device_id=DEVICE_B, registration_token=TOKEN_B) is False


def test_empty_registry_parses_and_rejects_every_attempt():
    registry = parse_device_registry("[]")
    assert registry.entries == {}
    assert eligible(registry) is False


def test_registry_mapping_is_read_only():
    registry = parse(entry())
    with pytest.raises(TypeError):
        registry.entries[DEVICE_A] = entry()


def test_registry_and_entry_are_frozen():
    registry = parse(entry())
    with pytest.raises(dataclasses.FrozenInstanceError):
        registry.entries = {}
    with pytest.raises(dataclasses.FrozenInstanceError):
        registry.entries[DEVICE_A].status = "revoked"


def test_repeated_verification_is_deterministic():
    registry = parse(entry())
    for _ in range(3):
        assert eligible(registry) is True
        assert eligible(registry, registration_token="wrong") is False


@pytest.mark.parametrize("raw", [
    "", "   ", "\t\n", "{not json", "[", "null", "{}", '{"device_id": "x"}',
    '"a string"', "42", "true", "false", "[1]", '["lab-host-01"]', "[null]",
    "[true]", "[[]]", None, 42, True, [], {}, b"[]",
])
def test_invalid_registry(raw):
    with pytest.raises(DeviceRegistryError):
        parse_device_registry(raw)


@pytest.mark.parametrize("first,second", [
    (entry(), {"device_id": DEVICE_B}),
    (entry(), entry(token_hash=HASH_B)),
    (entry(status="revoked"), entry(status="active")),
])
def test_reject_partial_or_duplicate_registry(first, second):
    with pytest.raises(DeviceRegistryError):
        parse(first, second)


@pytest.mark.parametrize("name", ["device_id", "token_hash", "status", "registered_at"])
def test_required_fields(name):
    item = entry()
    del item[name]
    with pytest.raises(DeviceRegistryError):
        parse(item)


INVALID_FIELDS = {
    "device_id": [None, True, 1, [], {}, "", "   ", "\t"],
    "registered_at": [None, True, 1, [], {}, "", "   "],
    "status": [None, True, 1, [], {}, "", "unknown", "ACTIVE", "Revoked",
               " active", "active ", "ACTIVE "],
    "token_hash": [
        None, True, 1, [], {}, "", "a" * 63, "a" * 65, "g" * 64, "z" * 64,
        HASH_A.upper(), " " + HASH_A, HASH_A + " ", HASH_A[:63] + " ",
        HASH_A + "\n", TOKEN_A,
    ],
}


@pytest.mark.parametrize("name,value", [
    (name, value) for name, values in INVALID_FIELDS.items() for value in values
])
def test_invalid_entry_field(name, value):
    with pytest.raises(DeviceRegistryError):
        parse(entry(**{name: value}))


def test_registered_at_format_is_not_validated():
    registry = parse(entry(registered_at="not-a-timestamp"))
    assert registry.entries[DEVICE_A].registered_at == "not-a-timestamp"


@pytest.mark.parametrize("name", ["registration_token", "token", "raw_token", "notes"])
def test_extra_fields_rejected(name):
    with pytest.raises(DeviceRegistryError):
        parse(entry(**{name: TOKEN_A if name != "notes" else "metadata"}))


def test_duplicate_token_hashes_across_devices_are_accepted():
    registry = parse(entry(), entry(device_id=DEVICE_B))
    assert eligible(registry) is True
    assert eligible(registry, device_id=DEVICE_B) is True


def test_active_device_with_correct_token_is_eligible():
    assert eligible(parse(entry())) is True


def test_device_id_matching_is_exact():
    registry = parse(entry())
    assert eligible(registry, device_id=DEVICE_A.upper()) is False
    assert eligible(registry, device_id=" " + DEVICE_A) is False
    assert eligible(registry, device_id=DEVICE_A + " ") is False


def test_padded_stored_device_id_requires_exact_supply():
    padded = " " + DEVICE_A + " "
    registry = parse(entry(device_id=padded))
    assert eligible(registry, device_id=padded) is True
    assert eligible(registry, device_id=DEVICE_A) is False


def test_registration_token_is_hashed_without_trimming():
    padded_token = "  padded-synthetic-token  "
    digest = hashlib.sha256(padded_token.encode("utf-8")).hexdigest()
    registry = parse(entry(token_hash=digest))
    assert eligible(registry, registration_token=padded_token) is True
    assert eligible(registry, registration_token=padded_token.strip()) is False


def test_non_ascii_token_is_hashed_as_utf8():
    token = "synthetic-token-\u00e9"
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert eligible(parse(entry(token_hash=digest)), registration_token=token) is True


def test_correct_id_with_wrong_token_is_rejected():
    assert eligible(parse(entry()), registration_token=TOKEN_B) is False


def test_unknown_id_with_correct_token_is_rejected():
    assert eligible(parse(entry()), device_id="unknown-host") is False


def test_device_a_id_with_device_b_token_is_rejected():
    registry = parse(entry(), entry(device_id=DEVICE_B, token_hash=HASH_B))
    assert eligible(registry, device_id=DEVICE_A, registration_token=TOKEN_B) is False
    assert eligible(registry, device_id=DEVICE_B, registration_token=TOKEN_A) is False


@pytest.mark.parametrize("value", [
    "", "   ", "\t\n", None, True, False, 1, 0, 1.5, [], {}, ["x"], {"a": 1},
])
def test_invalid_credentials(value):
    registry = parse(entry())
    assert eligible(registry, device_id=value) is False
    assert eligible(registry, registration_token=value) is False


def test_token_case_and_padding_variants_are_rejected():
    registry = parse(entry())
    assert eligible(registry, registration_token=TOKEN_A.upper()) is False
    assert eligible(registry, registration_token=" " + TOKEN_A) is False
    assert eligible(registry, registration_token=TOKEN_A + " ") is False
    assert eligible(registry, registration_token=TOKEN_A + "\n") is False


@pytest.mark.parametrize("token", ["\ud800", "\udfff", "token-\ud800-end"])
def test_malformed_unicode_token_is_rejected(token):
    assert eligible(parse(entry()), registration_token=token) is False


def test_credential_keywords_are_required():
    registry = parse(entry())
    with pytest.raises(TypeError):
        is_registered_device(registry, device_id=DEVICE_A)
    with pytest.raises(TypeError):
        is_registered_device(registry, registration_token=TOKEN_A)


def test_revocation_takes_effect_on_registry_replacement():
    active = parse(entry())
    assert eligible(active) is True
    replaced = parse(entry(status="revoked"))
    assert eligible(replaced) is False
    assert eligible(active) is True


def test_revoked_device_rejects_even_the_correct_token():
    registry = parse(entry(status="revoked"))
    assert eligible(registry, registration_token=TOKEN_A) is False


def test_old_registered_at_does_not_expire_a_device():
    registry = parse(entry(registered_at="2020-01-01T00:00:00Z"))
    assert eligible(registry) is True


def test_registry_representation_hides_hashes():
    registry = parse(entry(), entry(device_id=DEVICE_B, token_hash=HASH_B))
    rendered = f"{registry!r} {registry}"
    assert HASH_A not in rendered
    assert HASH_B not in rendered
    assert TOKEN_A not in rendered
    assert "devices=2" in rendered


def test_entry_representation_hides_hashes():
    stored = parse(entry()).entries[DEVICE_A]
    rendered = f"{stored!r} {stored}"
    assert HASH_A not in rendered
    assert TOKEN_A not in rendered
    assert DEVICE_A in rendered


def test_no_raw_registration_token_is_retained():
    registry = parse(entry())
    rendered = repr(registry) + str(dataclasses.asdict(registry.entries[DEVICE_A]))
    assert TOKEN_A not in rendered


@pytest.mark.parametrize(
    "raw",
    [
        registry_json(entry(token_hash=TOKEN_A)),
        registry_json({**entry(), "registration_token": TOKEN_A}),
        registry_json(entry(), entry()),
        "{not json " + TOKEN_A,
    ],
)
def test_error_messages_never_expose_sensitive_values(raw):
    with pytest.raises(DeviceRegistryError) as excinfo:
        parse_device_registry(raw)
    exc = excinfo.value
    rendered = "".join(traceback.format_exception(exc))
    for value in (TOKEN_A, HASH_A, DEVICE_A):
        assert value not in str(exc)
        assert value not in rendered
    assert exc.__cause__ is None


def test_json_parser_error_is_suppressed():
    with pytest.raises(DeviceRegistryError) as error:
        parse_device_registry("{invalid " + TOKEN_A)
    assert error.value.__suppress_context__ is True
    assert "JSONDecodeError" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize("device_id,expected,allowed", [
    (DEVICE_A, HASH_A, True),
    ("unknown-host", "0" * 64, False),
])
def test_digest_comparison(device_id, expected, allowed):
    registry = parse(entry())
    with patch.object(devices.hmac, "compare_digest", wraps=devices.hmac.compare_digest) as spy:
        assert eligible(registry, device_id=device_id) is allowed
    spy.assert_called_once_with(HASH_A, expected)


def test_registry_input_string_is_unchanged():
    raw = registry_json(entry())
    parse_device_registry(raw)
    assert raw == registry_json(entry())


def test_source_entry_mapping_is_unchanged():
    item = entry()
    before = dict(item)
    parse_device_registry(registry_json(item))
    assert item == before


def test_entry_type_is_exported():
    assert isinstance(parse(entry()).entries[DEVICE_A], DeviceEntry)


def test_import_requires_no_configuration(monkeypatch):
    for name in ("LAB_DEVICE_REGISTRY", "LAB_DEVICE_REGISTRATION_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    import importlib

    module = importlib.import_module("app.auth")
    assert module.parse_device_registry is parse_device_registry


def test_fresh_subprocess_import_succeeds_without_configuration():
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("LAB_DEVICE_REGISTRY", "LAB_DEVICE_REGISTRATION_TOKEN")
    }
    env["PYTHONPATH"] = str(BACKEND_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    code = (
        "import app.auth as a\n"
        "r = a.parse_device_registry('[]')\n"
        "print(a.is_registered_device(r, device_id='x', registration_token='y'))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=10
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"


def test_module_reads_no_environment(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("environment access is not allowed")

    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(os.environ, "get", forbidden)
    registry = parse(entry())
    assert eligible(registry) is True
