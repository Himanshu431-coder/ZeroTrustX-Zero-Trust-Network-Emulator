"""BFF sessions and CSRF checks with synthetic tokens and an injected clock."""

import dataclasses
import hashlib
import logging
import subprocess
import sys
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, call

import pytest

import app.auth as auth
from app.auth import sessions
from app.auth.sessions import (
    SESSION_MAX_AGE_SECONDS,
    BrowserSession,
    CSRFError,
    SessionError,
    SessionStart,
    SessionStore,
    requires_csrf,
    validate_csrf,
)

BASE_NOW = 1000.0
TOKEN = "synthetic-access-token"
OTHER_TOKEN = "synthetic-access-token-two"
BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"


class FakeClock:
    def __init__(self, now=BASE_NOW):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_store(now=BASE_NOW):
    clock = FakeClock(now)
    return SessionStore(clock=clock), clock


def start(store, *, access_token=TOKEN, expires_at=BASE_NOW + 300):
    return store.create(access_token=access_token, expires_at=expires_at)


@pytest.fixture
def store():
    return SessionStore(clock=FakeClock())


@pytest.fixture
def result(store):
    return start(store)


def plan_draws(monkeypatch, values):
    source = Mock(side_effect=values)
    monkeypatch.setattr(sessions.secrets, "token_urlsafe", source)
    return source


def expect_session_error(store, session_id):
    with pytest.raises(SessionError) as excinfo:
        store.resolve(session_id)
    assert str(excinfo.value) == "local session unavailable"
    return excinfo.value


def expect_csrf_error(session, supplied):
    with pytest.raises(CSRFError) as excinfo:
        validate_csrf(session, supplied)
    assert str(excinfo.value) == "csrf validation failed"
    return excinfo.value


def test_creation_returns_only_the_intended_fields(store, result):
    assert isinstance(result, SessionStart)
    assert {f.name for f in dataclasses.fields(result)} == {"session_id", "csrf_token", "max_age"}
    assert len(result.session_id) == 43
    assert len(result.csrf_token) == 43
    assert result.max_age == 300


def test_both_draws_request_thirty_two_bytes(store, monkeypatch):
    sizes = plan_draws(monkeypatch, ["s" * 43, "c" * 43])
    result = start(store)
    assert sizes.call_args_list == [call(32), call(32)]
    assert result.session_id == "s" * 43
    assert result.csrf_token == "c" * 43


def test_session_and_csrf_secrets_are_independent_and_fresh(store):
    results = [start(store) for _ in range(5)]
    identifiers = {item.session_id for item in results}
    tokens = {item.csrf_token for item in results}
    assert len(identifiers) == 5
    assert len(tokens) == 5
    assert not identifiers & tokens


def test_server_side_record_holds_the_token_and_expiry(store):
    result = start(store, expires_at=BASE_NOW + 250)
    session = store.resolve(result.session_id)
    assert isinstance(session, BrowserSession)
    assert session.access_token == TOKEN
    assert session.expires_at == BASE_NOW + 250
    assert session.csrf_token == result.csrf_token
    assert {f.name for f in dataclasses.fields(session)} == {
        "access_token", "expires_at", "csrf_token",
    }


def test_records_are_immutable(store, result):
    session = store.resolve(result.session_id)
    with pytest.raises(dataclasses.FrozenInstanceError):
        session.access_token = "changed"
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.session_id = "changed"


def test_multiple_sessions_coexist_independently(store):
    first = start(store, access_token=TOKEN)
    second = start(store, access_token=OTHER_TOKEN)
    assert store.resolve(first.session_id).access_token == TOKEN
    assert store.resolve(second.session_id).access_token == OTHER_TOKEN
    assert first.csrf_token != second.csrf_token


@pytest.mark.parametrize(
    "remaining,expected", [(300, 300), (280.7, 280), (1.0, 1), (59.99, 59)]
)
def test_max_age_is_floored_remaining_lifetime(store, remaining, expected):
    assert start(store, expires_at=BASE_NOW + remaining).max_age == expected


@pytest.mark.parametrize("value", [None, "", "   ", "\t\n", 42, True, [], {}, b"token"])
def test_invalid_access_token_is_rejected(store, value):
    with pytest.raises(SessionError):
        store.create(access_token=value, expires_at=BASE_NOW + 300)


@pytest.mark.parametrize(
    "expires_at",
    [
        None,
        True,
        False,
        "1300",
        [],
        {},
        float("nan"),
        float("inf"),
        float("-inf"),
        BASE_NOW,
        BASE_NOW - 1,
        BASE_NOW + 0.999,
        BASE_NOW + 301,
        10**10,
        10**400,
    ],
)
def test_invalid_expiry_is_rejected(store, expires_at):
    with pytest.raises(SessionError):
        store.create(access_token=TOKEN, expires_at=expires_at)


def test_rejected_creation_stores_nothing(store):
    with pytest.raises(SessionError):
        store.create(access_token=TOKEN, expires_at=BASE_NOW + 0.5)
    assert store._sessions == {}


def test_resolution_is_reusable_and_returns_the_original_token(store, result):
    for _ in range(3):
        assert store.resolve(result.session_id).access_token == TOKEN


@pytest.mark.parametrize(
    "value",
    [
        None, "", "   ", "\t", "unknown-session", 42, True, [], {}, b"x" * 43,
        "\ud800", "session-\udfff",
    ],
)
def test_unusable_session_id_is_rejected(store, result, value):
    expect_session_error(store, value)
    assert store.resolve(result.session_id).access_token == TOKEN


@pytest.mark.parametrize("transform", [str.upper, lambda v: " " + v, lambda v: v + " "])
def test_identifier_variants_are_rejected(store, transform, monkeypatch):
    plan_draws(monkeypatch, ["s" * 43, "c" * 43])
    result = start(store)
    expect_session_error(store, transform(result.session_id))
    assert store.resolve(result.session_id).access_token == TOKEN


def test_separate_stores_are_isolated():
    first, _ = make_store()
    second, _ = make_store()
    result = start(first)
    expect_session_error(second, result.session_id)
    assert first.resolve(result.session_id).access_token == TOKEN


def test_a_new_store_after_restart_has_no_sessions():
    original, _ = make_store()
    result = start(original)
    restarted, _ = make_store()
    expect_session_error(restarted, result.session_id)


@pytest.mark.parametrize("elapsed", [0.0, 150.0, 299.999])
def test_before_expiry_resolves(elapsed):
    store, clock = make_store()
    result = start(store)
    clock.advance(elapsed)
    assert store.resolve(result.session_id).access_token == TOKEN


@pytest.mark.parametrize("elapsed", [300.0, 300.001, 900.0])
def test_at_or_after_expiry_is_rejected(elapsed):
    store, clock = make_store()
    result = start(store)
    clock.advance(elapsed)
    expect_session_error(store, result.session_id)


def test_jwt_leeway_does_not_extend_the_session():
    store, clock = make_store()
    result = start(store)
    clock.advance(300.0)
    expect_session_error(store, result.session_id)


def test_repeated_lookup_does_not_slide_expiry():
    store, clock = make_store()
    result = start(store)
    clock.advance(200.0)
    store.resolve(result.session_id)
    clock.advance(100.0)
    expect_session_error(store, result.session_id)


def test_csrf_validation_does_not_extend_expiry():
    store, clock = make_store()
    result = start(store)
    clock.advance(200.0)
    validate_csrf(store.resolve(result.session_id), result.csrf_token)
    clock.advance(100.0)
    expect_session_error(store, result.session_id)


def test_lazy_cleanup_removes_abandoned_entries_and_keeps_live_ones():
    store, clock = make_store(now=0.0)
    abandoned = store.create(access_token=TOKEN, expires_at=100.0)
    clock.advance(50.0)
    live = store.create(access_token=OTHER_TOKEN, expires_at=350.0)
    clock.advance(60.0)
    store.create(access_token=TOKEN, expires_at=410.0)

    abandoned_key = hashlib.sha256(abandoned.session_id.encode("utf-8")).hexdigest()
    live_key = hashlib.sha256(live.session_id.encode("utf-8")).hexdigest()
    assert abandoned_key not in store._sessions
    assert live_key in store._sessions
    assert store.resolve(live.session_id).access_token == OTHER_TOKEN


def test_correct_token_is_accepted_and_reusable(store, result):
    session = store.resolve(result.session_id)
    for _ in range(3):
        assert validate_csrf(session, result.csrf_token) is None


@pytest.mark.parametrize(
    "supplied",
    [
        None, "", "   ", "\t\n", "wrong-token", 42, True, [], {}, b"x" * 43,
        "\u00e9" * 43, "\ud800", "token-\udfff",
    ],
)
def test_invalid_csrf_token_is_rejected(store, result, supplied):
    expect_csrf_error(store.resolve(result.session_id), supplied)


@pytest.mark.parametrize("transform", [str.upper, lambda v: " " + v, lambda v: v + " "])
def test_csrf_variants_are_rejected(store, transform, monkeypatch):
    plan_draws(monkeypatch, ["s" * 43, "c" * 43])
    result = start(store)
    expect_csrf_error(store.resolve(result.session_id), transform(result.csrf_token))


def test_other_session_token_and_session_id_are_rejected(store):
    first = start(store)
    second = start(store, access_token=OTHER_TOKEN)
    session = store.resolve(first.session_id)
    expect_csrf_error(session, second.csrf_token)
    expect_csrf_error(session, first.session_id)


def test_failed_csrf_does_not_destroy_the_session(store, result):
    session = store.resolve(result.session_id)
    expect_csrf_error(session, "wrong-token")
    assert store.resolve(result.session_id).access_token == TOKEN
    assert validate_csrf(store.resolve(result.session_id), result.csrf_token) is None


def test_comparison_uses_compare_digest(store, result, monkeypatch):
    spy = Mock(wraps=sessions.hmac.compare_digest)
    monkeypatch.setattr(sessions.hmac, "compare_digest", spy)
    validate_csrf(store.resolve(result.session_id), result.csrf_token)
    token = result.csrf_token.encode()
    spy.assert_called_once_with(token, token)


@pytest.mark.parametrize(
    "method,expected",
    [
        ("POST", True), ("PUT", True), ("PATCH", True), ("DELETE", True),
        ("GET", False), ("HEAD", False),
        ("OPTIONS", False), ("TRACE", False), ("CONNECT", False),
        ("post", False), ("Post", False), ("get", False),
        (" POST", False), ("POST ", False), ("", False),
        (None, False), (42, False), ([], False),
    ],
)
def test_requires_csrf(method, expected):
    assert requires_csrf(method) is expected


def test_invalidate_removes_a_live_session(store, result):
    assert store.invalidate(result.session_id) is True
    expect_session_error(store, result.session_id)
    assert store.invalidate(result.session_id) is False


@pytest.mark.parametrize("value", [None, "", "   ", "unknown", 42, [], "\ud800"])
def test_invalidate_unusable_id_is_false_and_preserves_sessions(store, result, value):
    assert store.invalidate(value) is False
    assert store.resolve(result.session_id).access_token == TOKEN


def test_invalidate_preserves_other_sessions(store):
    first = start(store)
    second = start(store, access_token=OTHER_TOKEN)
    store.invalidate(first.session_id)
    assert store.resolve(second.session_id).access_token == OTHER_TOKEN


def test_invalidate_expired_session_is_false():
    store, clock = make_store()
    result = start(store)
    clock.advance(300.0)
    assert store.invalidate(result.session_id) is False


def test_logout_with_correct_token_removes_the_session(store, result):
    assert store.logout(session_id=result.session_id, csrf_token=result.csrf_token) is None
    expect_session_error(store, result.session_id)


@pytest.mark.parametrize("supplied", [None, "", "   ", "wrong-token", 42, []])
def test_logout_with_bad_csrf_preserves_the_session(store, result, supplied):
    with pytest.raises(CSRFError):
        store.logout(session_id=result.session_id, csrf_token=supplied)
    assert store.resolve(result.session_id).access_token == TOKEN


def test_logout_with_other_session_token_preserves_the_session(store):
    first = start(store)
    second = start(store, access_token=OTHER_TOKEN)
    with pytest.raises(CSRFError):
        store.logout(session_id=first.session_id, csrf_token=second.csrf_token)
    assert store.resolve(first.session_id).access_token == TOKEN
    assert store.resolve(second.session_id).access_token == OTHER_TOKEN


def test_expired_session_cannot_log_out():
    store, clock = make_store()
    result = start(store)
    clock.advance(300.0)
    with pytest.raises(SessionError):
        store.logout(session_id=result.session_id, csrf_token=result.csrf_token)


@pytest.mark.parametrize("value", [None, "", "unknown-session", 42, []])
def test_logout_with_unusable_id_is_rejected(store, result, value):
    with pytest.raises(SessionError):
        store.logout(session_id=value, csrf_token=result.csrf_token)
    assert store.resolve(result.session_id).access_token == TOKEN


def test_repeated_logout_cannot_revive_the_session(store, result):
    store.logout(session_id=result.session_id, csrf_token=result.csrf_token)
    with pytest.raises(SessionError):
        store.logout(session_id=result.session_id, csrf_token=result.csrf_token)
    expect_session_error(store, result.session_id)


def test_concurrent_logout_permits_exactly_one_success(store, result):
    barrier = threading.Barrier(2)

    def attempt():
        barrier.wait(timeout=5)
        try:
            store.logout(session_id=result.session_id, csrf_token=result.csrf_token)
        except SessionError:
            return "rejected"
        return "removed"

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(attempt) for _ in range(2)]
        outcomes = [future.result(timeout=5) for future in futures]

    assert sorted(outcomes) == ["rejected", "removed"]
    expect_session_error(store, result.session_id)


def test_representations_hide_every_secret(store, result):
    session = store.resolve(result.session_id)
    key = hashlib.sha256(result.session_id.encode("utf-8")).hexdigest()
    sensitive = [TOKEN, result.session_id, result.csrf_token, key]
    for rendered in (
        repr(result), str(result), repr(session), str(session), repr(store), str(store)
    ):
        for value in sensitive:
            assert value not in rendered


def test_raw_identifier_is_not_retained_and_keys_are_hashes(store, result):
    key = hashlib.sha256(result.session_id.encode("utf-8")).hexdigest()
    assert list(store._sessions) == [key]
    stored = dataclasses.asdict(store._sessions[key])
    assert result.session_id not in str(stored)
    assert "session_id" not in stored


def test_error_messages_are_fixed_and_hide_input(store, result):
    sensitive_id, bad_csrf = "S" * 43, "T" * 43
    error = expect_session_error(store, sensitive_id)
    csrf_error = expect_csrf_error(store.resolve(result.session_id), bad_csrf)
    for exc in (error, csrf_error):
        rendered = "".join(traceback.format_exception(exc))
        for value in (sensitive_id, bad_csrf, result.session_id, result.csrf_token, TOKEN):
            assert value not in rendered


def test_no_output_or_logging(store, result, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    session = store.resolve(result.session_id)
    validate_csrf(session, result.csrf_token)
    with pytest.raises(CSRFError):
        validate_csrf(session, "wrong")
    store.logout(session_id=result.session_id, csrf_token=result.csrf_token)
    assert capsys.readouterr() == ("", "")
    assert caplog.records == []


def test_randomness_failure_propagates(store, monkeypatch):
    plan_draws(monkeypatch, [RuntimeError("no entropy")])
    with pytest.raises(RuntimeError, match="no entropy"):
        start(store)


def test_failed_creation_preserves_existing_sessions(store, result, monkeypatch):
    plan_draws(monkeypatch, ["s" * 43, RuntimeError("no entropy")])
    with pytest.raises(RuntimeError, match="no entropy"):
        start(store, access_token=OTHER_TOKEN)
    assert store.resolve(result.session_id).access_token == TOKEN


def test_creation_delay_reduces_cookie_lifetime():
    clock = Mock(side_effect=[BASE_NOW, BASE_NOW + 2.25])
    assert start(SessionStore(clock=clock)).max_age == 297


def test_expiry_during_creation_stores_nothing():
    store = SessionStore(clock=Mock(side_effect=[BASE_NOW, BASE_NOW + 300]))
    with pytest.raises(SessionError):
        start(store)
    assert store._sessions == {}


def test_forced_identifier_collision_cannot_overwrite(store, monkeypatch):
    existing = start(store)
    plan_draws(monkeypatch, [existing.session_id, "c" * 43])
    with pytest.raises(RuntimeError):
        start(store, access_token=OTHER_TOKEN)
    assert store.resolve(existing.session_id).access_token == TOKEN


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
    ],
)
def test_public_names_are_exported(name):
    assert name in auth.__all__
    assert hasattr(auth, name)


def test_session_max_age_constant():
    assert SESSION_MAX_AGE_SECONDS == 300


def test_existing_modules_remain_functional():
    verifier = auth.generate_code_verifier()
    assert auth.generate_code_challenge(verifier)
    transactions = auth.LoginTransactionStore()
    login = transactions.start()
    assert transactions.consume(
        correlation_cookie=login.correlation_cookie, state=login.state
    ).state == login.state


def test_fresh_import_generates_no_secrets():
    code = """
from unittest.mock import patch
with patch("secrets.token_urlsafe", side_effect=AssertionError("unexpected randomness")) as rng:
    import app.auth
    store = app.auth.SessionStore()
    rng.assert_not_called()
    print(type(store).__name__)
"""
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=BACKEND_DIR, capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "SessionStore"
