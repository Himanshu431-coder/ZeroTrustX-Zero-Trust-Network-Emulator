"""PKCE generation, validation and authentication package compatibility."""

import base64
import hashlib
import json
import logging
import re
import subprocess
import sys
import traceback
from pathlib import Path
from unittest.mock import Mock, call

import pytest

import app.auth as auth
from app.auth import pkce

# RFC 7636, Appendix B
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
SAFE_MESSAGE = "invalid PKCE code verifier"
BASE64URL_43 = re.compile(r"[A-Za-z0-9_-]{43}")
BACKEND = Path(__file__).resolve().parents[1] / "backend"


def test_generated_verifier_shape():
    verifier = pkce.generate_code_verifier()
    assert isinstance(verifier, str)
    assert BASE64URL_43.fullmatch(verifier)


def test_generation_requests_32_bytes(monkeypatch):
    source = Mock(return_value="x" * 43)
    monkeypatch.setattr(pkce.secrets, "token_urlsafe", source)
    assert pkce.generate_code_verifier() == "x" * 43
    source.assert_called_once_with(32)


def test_fresh_randomness_on_every_call(monkeypatch):
    values = [char * 43 for char in "abc"]
    source = Mock(side_effect=values)
    monkeypatch.setattr(pkce.secrets, "token_urlsafe", source)
    assert [pkce.generate_code_verifier() for _ in values] == values
    assert source.call_args_list == [call(32)] * len(values)


def test_generated_verifiers_are_not_reused():
    assert len({pkce.generate_code_verifier() for _ in range(20)}) == 20


@pytest.mark.parametrize("error", [RuntimeError, NotImplementedError, OSError])
def test_randomness_failures_propagate(monkeypatch, error):
    failure = error("randomness unavailable")
    monkeypatch.setattr(pkce.secrets, "token_urlsafe", Mock(side_effect=failure))
    with pytest.raises(error) as caught:
        pkce.generate_code_verifier()
    assert caught.value is failure


@pytest.mark.parametrize(
    "verifier",
    [char * 43 for char in "aAz09-._~"] + ["a" * 128, "ABCdef012-._~" * 4, RFC_VERIFIER],
)
def test_valid_verifiers(verifier):
    challenge = pkce.generate_code_challenge(verifier)
    assert isinstance(challenge, str)
    assert BASE64URL_43.fullmatch(challenge)


def test_all_valid_lengths():
    for length in range(43, 129):
        assert BASE64URL_43.fullmatch(pkce.generate_code_challenge("a" * length))


BAD_CHARS = "\t\r\n\x00+/\\=%?#\u00e9\u0661\U0001f642\ud800\udfff"
INVALID_TEXT = [
    "", "a", "a" * 42, "a" * 129, "a" * 1000, " " * 43,
    " " + "a" * 42, "a" * 42 + " ",
    "a" * 21 + " " + "a" * 21, "a" * 21 + "\n" + "a" * 21,
] + ["a" * 42 + char for char in BAD_CHARS]
INVALID_TYPES = [
    None, True, False, 1, 0, 1.5, b"a" * 43, bytearray(b"a" * 43),
    ["a" * 43], {"verifier": "a" * 43}, ("a" * 43,),
]


@pytest.mark.parametrize("value", INVALID_TEXT + INVALID_TYPES)
def test_invalid_verifier(value):
    with pytest.raises(ValueError) as caught:
        pkce.generate_code_challenge(value)
    assert str(caught.value) == SAFE_MESSAGE


def test_rfc_7636_appendix_b():
    assert pkce.generate_code_challenge(RFC_VERIFIER) == RFC_CHALLENGE


def test_challenge_is_deterministic():
    assert [pkce.generate_code_challenge(RFC_VERIFIER) for _ in range(2)] == [RFC_CHALLENGE] * 2


def test_distinct_verifiers_give_distinct_challenges():
    values = ["a" * 43, "A" * 43, "b" * 43, "a" * 44, "a" * 128, RFC_VERIFIER]
    assert len({pkce.generate_code_challenge(v) for v in values}) == len(values)


def test_challenge_encodes_raw_digest():
    challenge = pkce.generate_code_challenge(RFC_VERIFIER)
    digest = base64.urlsafe_b64decode(challenge + "=")
    assert len(digest) == 32
    assert digest == hashlib.sha256(RFC_VERIFIER.encode("ascii")).digest()


def test_generated_verifier_works_with_challenge():
    verifier = pkce.generate_code_verifier()
    assert BASE64URL_43.fullmatch(pkce.generate_code_challenge(verifier))


def test_exception_hides_verifier():
    sensitive = "S" * 43
    with pytest.raises(ValueError) as caught:
        pkce.generate_code_challenge(sensitive + "!")
    error = caught.value
    assert str(error) == SAFE_MESSAGE
    assert sensitive not in repr(error.args)
    assert sensitive not in "".join(traceback.format_exception(error))


def test_no_output_or_logging(capsys, caplog):
    caplog.set_level(logging.DEBUG)
    pkce.generate_code_challenge(pkce.generate_code_verifier())
    with pytest.raises(ValueError):
        pkce.generate_code_challenge("too-short")
    assert capsys.readouterr() == ("", "")
    assert not caplog.records


def test_import_generates_no_verifier():
    code = """
from unittest.mock import patch
with patch("secrets.token_urlsafe", side_effect=AssertionError("unexpected randomness")) as rng:
    import app.auth.pkce
    rng.assert_not_called()
    print(app.auth.pkce.PKCE_METHOD)
"""
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=BACKEND, capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "S256"


@pytest.mark.parametrize("name", [
    "DeviceEntry", "DeviceRegistry", "DeviceRegistryError",
    "is_registered_device", "parse_device_registry",
    "PKCE_METHOD", "generate_code_challenge", "generate_code_verifier",
])
def test_public_exports(name):
    assert name in auth.__all__
    assert hasattr(auth, name)


def test_method_is_s256():
    assert auth.PKCE_METHOD == "S256"


def test_device_registration_still_works():
    token = "synthetic-registration-token"
    entry = {
        "device_id": "lab-host-01",
        "token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "status": "active",
        "registered_at": "2026-12-18T09:00:00Z",
    }
    registry = auth.parse_device_registry(json.dumps([entry]))
    assert auth.is_registered_device(
        registry, device_id=entry["device_id"], registration_token=token
    ) is True
