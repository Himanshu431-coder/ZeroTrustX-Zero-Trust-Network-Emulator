"""Browser-bound login transactions with a deterministic clock."""

import dataclasses
import hashlib
import json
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
from app.auth import transactions
from app.auth.pkce import generate_code_challenge
from app.auth.transactions import (
    LOGIN_TRANSACTION_TTL_SECONDS,
    LoginStart,
    LoginTransaction,
    LoginTransactionError,
    LoginTransactionStore,
)

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
APPROVED_DETAILS = {
    "correlation_missing",
    "correlation_invalid",
    "transaction_expired",
    "state_missing",
    "state_mismatch",
}
SAFE_MESSAGE = "login transaction invalid"


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_store(now=1000.0):
    clock = FakeClock(now)
    return LoginTransactionStore(clock=clock), clock


def consume(store, start):
    return store.consume(correlation_cookie=start.correlation_cookie, state=start.state)


def expect_rejection(store, *, cookie, state, detail):
    with pytest.raises(LoginTransactionError) as excinfo:
        store.consume(correlation_cookie=cookie, state=state)
    assert excinfo.value.detail == detail
    assert str(excinfo.value) == SAFE_MESSAGE
    return excinfo.value


def assert_unusable(store, start, detail="correlation_invalid"):
    expect_rejection(store, cookie=start.correlation_cookie, state=start.state, detail=detail)


@pytest.fixture
def store():
    return LoginTransactionStore(clock=FakeClock())


def test_start_returns_a_well_formed_login_start(store):
    start = store.start()
    assert isinstance(start, LoginStart)
    for value in (start.state, start.nonce, start.correlation_cookie):
        assert isinstance(value, str)
        assert len(value) == 43
    assert start.code_challenge


def test_generated_values_are_independent_and_fresh(store):
    starts = [store.start() for _ in range(5)]
    for attribute in ("state", "nonce", "correlation_cookie", "code_challenge"):
        assert len({getattr(item, attribute) for item in starts}) == 5
    values = [(s.state, s.nonce, s.correlation_cookie) for s in starts]
    assert len({value for group in values for value in group}) == 15


def test_every_draw_requests_thirty_two_bytes(store, monkeypatch):
    values = [char * 43 for char in "sncv"]
    source = Mock(side_effect=values)
    monkeypatch.setattr(transactions.secrets, "token_urlsafe", source)
    start = store.start()
    tx = consume(store, start)
    assert [start.state, start.nonce, start.correlation_cookie, tx.code_verifier] == values
    assert source.call_args_list == [call(32)] * 4


def test_expiry_is_one_hundred_and_twenty_seconds():
    store, _ = make_store(now=500.0)
    start = store.start()
    assert LOGIN_TRANSACTION_TTL_SECONDS == 120
    assert consume(store, start).expires_at == 620.0


def test_records_are_immutable(store):
    start = store.start()
    transaction = consume(store, start)
    with pytest.raises(dataclasses.FrozenInstanceError):
        transaction.state = "other"
    with pytest.raises(dataclasses.FrozenInstanceError):
        start.correlation_cookie = "other"


def test_login_start_does_not_expose_the_verifier(store):
    start = store.start()
    names = {field.name for field in dataclasses.fields(start)}
    assert names == {"state", "nonce", "code_challenge", "correlation_cookie"}


def test_challenge_matches_the_stored_verifier(store):
    start = store.start()
    transaction = consume(store, start)
    assert generate_code_challenge(transaction.code_verifier) == start.code_challenge


def test_consumption_returns_the_original_material(store):
    start = store.start()
    transaction = consume(store, start)
    assert isinstance(transaction, LoginTransaction)
    assert transaction.state == start.state
    assert transaction.nonce == start.nonce
    assert (
        transaction.correlation_hash
        == hashlib.sha256(start.correlation_cookie.encode("utf-8")).hexdigest()
    )
    assert generate_code_challenge(transaction.code_verifier) == start.code_challenge


def test_transaction_is_one_time(store):
    start = store.start()
    consume(store, start)
    assert_unusable(store, start)


def test_consumed_record_does_not_retain_the_raw_cookie(store):
    start = store.start()
    transaction = consume(store, start)
    names = {field.name for field in dataclasses.fields(transaction)}
    assert names == {"state", "nonce", "code_verifier", "correlation_hash", "expires_at"}
    assert start.correlation_cookie not in str(dataclasses.asdict(transaction))


@pytest.mark.parametrize(
    "cookie,detail",
    [
        (None, "correlation_missing"),
        ("", "correlation_missing"),
        ("   ", "correlation_missing"),
        ("\t\n", "correlation_missing"),
        ("unknown-cookie", "correlation_invalid"),
        (42, "correlation_invalid"),
        (True, "correlation_invalid"),
        ([], "correlation_invalid"),
        ({}, "correlation_invalid"),
        (b"c" * 43, "correlation_invalid"),
        ("\ud800", "correlation_invalid"),
        ("token-\udfff", "correlation_invalid"),
    ],
)
def test_unusable_cookie_is_rejected_without_consuming(store, cookie, detail):
    start = store.start()
    expect_rejection(store, cookie=cookie, state=start.state, detail=detail)
    assert consume(store, start).state == start.state


@pytest.mark.parametrize(
    "transform", [str.upper, lambda value: " " + value, lambda value: value + " "]
)
def test_cookie_variants_are_rejected(store, transform, monkeypatch):
    fixed_draws(monkeypatch, "c" * 43)
    start = store.start()
    expect_rejection(
        store,
        cookie=transform(start.correlation_cookie),
        state=start.state,
        detail="correlation_invalid",
    )
    assert consume(store, start).state == start.state


def test_state_alone_never_locates_a_transaction(store):
    start = store.start()
    expect_rejection(store, cookie=None, state=start.state, detail="correlation_missing")
    assert consume(store, start).state == start.state


@pytest.mark.parametrize(
    "state,detail",
    [
        (None, "state_missing"),
        ("", "state_missing"),
        ("   ", "state_missing"),
        ("\t", "state_missing"),
        ("wrong-state", "state_mismatch"),
        (42, "state_mismatch"),
        (True, "state_mismatch"),
        ([], "state_mismatch"),
        ({}, "state_mismatch"),
        ("\u00e9" * 43, "state_mismatch"),
        ("\ud800", "state_mismatch"),
    ],
)
def test_state_failure_still_consumes_the_transaction(store, state, detail):
    start = store.start()
    expect_rejection(store, cookie=start.correlation_cookie, state=state, detail=detail)
    assert_unusable(store, start)


@pytest.mark.parametrize(
    "transform", [str.upper, lambda value: " " + value, lambda value: value + " "]
)
def test_state_variants_are_rejected_and_consume(store, transform, monkeypatch):
    fixed_draws(monkeypatch, "c" * 43)
    start = store.start()
    expect_rejection(
        store,
        cookie=start.correlation_cookie,
        state=transform(start.state),
        detail="state_mismatch",
    )
    assert_unusable(store, start)


@pytest.mark.parametrize("elapsed", [0.0, 60.0, 119.999])
def test_before_expiry_is_valid(elapsed):
    store, clock = make_store()
    start = store.start()
    clock.advance(elapsed)
    assert consume(store, start).state == start.state


@pytest.mark.parametrize("elapsed", [120.0, 120.001, 500.0])
def test_at_or_after_expiry_is_rejected(elapsed):
    store, clock = make_store()
    start = store.start()
    clock.advance(elapsed)
    assert_unusable(store, start, "transaction_expired")
    assert_unusable(store, start)


def test_expiry_is_not_extended_by_lookup():
    store, clock = make_store()
    start = store.start()
    clock.advance(119.0)
    expect_rejection(store, cookie=start.correlation_cookie, state="wrong", detail="state_mismatch")
    clock.advance(1.0)
    assert_unusable(store, start)


def test_lazy_cleanup_removes_abandoned_entries_and_keeps_live_ones():
    store, clock = make_store(now=0.0)
    abandoned = store.start()
    clock.advance(60.0)
    live = store.start()
    clock.advance(60.0)
    store.start()  # triggers cleanup

    # White-box assertion: only removal, not rejection, proves cleanup happened.
    abandoned_hash = hashlib.sha256(abandoned.correlation_cookie.encode("utf-8")).hexdigest()
    live_hash = hashlib.sha256(live.correlation_cookie.encode("utf-8")).hexdigest()
    assert abandoned_hash not in store._pending
    assert live_hash in store._pending
    assert consume(store, live).state == live.state


def test_cleanup_does_not_preclassify_the_target():
    store, clock = make_store()
    start = store.start()
    clock.advance(120.0)
    assert_unusable(store, start, "transaction_expired")


def test_own_cookie_and_state_succeeds_once(store):
    start = store.start()
    assert consume(store, start).state == start.state
    assert_unusable(store, start)


def test_other_browser_without_cookie_cannot_use_the_state(store):
    browser_a = store.start()
    expect_rejection(store, cookie=None, state=browser_a.state, detail="correlation_missing")
    assert consume(store, browser_a).state == browser_a.state


def test_other_browser_cookie_with_foreign_state_consumes_its_own(store):
    browser_a = store.start()
    browser_b = store.start()
    expect_rejection(
        store, cookie=browser_b.correlation_cookie, state=browser_a.state, detail="state_mismatch"
    )
    assert_unusable(store, browser_b)
    assert consume(store, browser_a).state == browser_a.state


@pytest.mark.parametrize("state", [None, "wrong-state"])
def test_consume_before_state_validation(store, state):
    start = store.start()
    expect_rejection(
        store,
        cookie=start.correlation_cookie,
        state=state,
        detail="state_missing" if state is None else "state_mismatch",
    )
    assert_unusable(store, start)


def test_supersession_invalidates_the_previous_transaction(store):
    browser_a = store.start()
    browser_b = store.start()
    replacement = store.start(previous_cookie=browser_a.correlation_cookie)

    assert_unusable(store, browser_a)
    assert consume(store, replacement).state == replacement.state
    assert consume(store, browser_b).state == browser_b.state


def test_old_callback_with_the_replacement_cookie_fails(store):
    original = store.start()
    replacement = store.start(previous_cookie=original.correlation_cookie)
    expect_rejection(
        store, cookie=replacement.correlation_cookie, state=original.state, detail="state_mismatch"
    )
    assert_unusable(store, replacement)


@pytest.mark.parametrize("previous", [None, "unknown-cookie", "", "   ", 42, [], "\ud800"])
def test_unusable_previous_cookie_preserves_unrelated_transactions(store, previous):
    existing = store.start()
    store.start(previous_cookie=previous)
    assert consume(store, existing).state == existing.state


def test_exactly_one_concurrent_consumer_succeeds(store):
    start = store.start()
    barrier = threading.Barrier(2)

    def attempt():
        barrier.wait(timeout=5)
        try:
            transaction = store.consume(
                correlation_cookie=start.correlation_cookie, state=start.state
            )
        except LoginTransactionError as exc:
            return ("rejected", exc.detail)
        return ("consumed", transaction.state)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(attempt) for _ in range(2)]
        outcomes = [future.result(timeout=5) for future in futures]

    assert sorted(outcomes) == [("consumed", start.state), ("rejected", "correlation_invalid")]


def test_representations_hide_transaction_material(store):
    start = store.start()
    transaction = consume(store, start)
    sensitive = [
        start.code_challenge,
        start.state,
        start.nonce,
        start.correlation_cookie,
        transaction.code_verifier,
        transaction.correlation_hash,
    ]
    rendered = f"{start} {start!r} {transaction} {transaction!r} {store} {store!r}"
    for value in sensitive:
        assert value not in rendered


def test_error_message_and_detail_are_fixed(store):
    start = store.start()
    exc = expect_rejection(
        store, cookie=start.correlation_cookie, state="wrong", detail="state_mismatch"
    )
    assert str(exc) == SAFE_MESSAGE
    assert exc.detail in APPROVED_DETAILS
    assert start.correlation_cookie not in repr(exc)
    assert start.state not in repr(exc)


def test_traceback_hides_callback_input(store):
    start = store.start()
    sensitive_cookie = "S" * 43
    with pytest.raises(LoginTransactionError) as excinfo:
        store.consume(correlation_cookie=sensitive_cookie, state=start.state)
    exc = excinfo.value
    rendered = "".join(traceback.format_exception(exc))
    assert sensitive_cookie not in rendered
    assert start.state not in rendered
    assert start.correlation_cookie not in rendered


def test_no_output_or_logging(store, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    start = store.start()
    consume(store, start)
    with pytest.raises(LoginTransactionError):
        store.consume(correlation_cookie=None, state=None)
    assert capsys.readouterr() == ("", "")
    assert caplog.records == []


@pytest.mark.parametrize(
    "name",
    [
        "DeviceEntry",
        "DeviceRegistry",
        "DeviceRegistryError",
        "is_registered_device",
        "parse_device_registry",
        "PKCE_METHOD",
        "generate_code_challenge",
        "generate_code_verifier",
        "LOGIN_TRANSACTION_TTL_SECONDS",
        "LoginStart",
        "LoginTransaction",
        "LoginTransactionError",
        "LoginTransactionStore",
    ],
)
def test_public_names_are_exported(name):
    assert name in auth.__all__
    assert hasattr(auth, name)


def test_real_pkce_helpers_are_used(store, monkeypatch):
    verifier = Mock(wraps=transactions.generate_code_verifier)
    challenge = Mock(wraps=generate_code_challenge)
    monkeypatch.setattr(transactions, "generate_code_verifier", verifier)
    monkeypatch.setattr(transactions, "generate_code_challenge", challenge)
    start = store.start()
    tx = consume(store, start)
    verifier.assert_called_once_with()
    challenge.assert_called_once_with(tx.code_verifier)
    assert start.code_challenge == generate_code_challenge(tx.code_verifier)


def test_transaction_follows_successful_registration(store):
    token = "synthetic-registration-token"
    entry = {
        "device_id": "lab-host-01",
        "token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "status": "active",
        "registered_at": "2026-12-18T09:00:00Z",
    }
    registry = auth.parse_device_registry(json.dumps([entry]))

    def begin(value):
        if auth.is_registered_device(
            registry, device_id=entry["device_id"], registration_token=value
        ):
            return store.start()
        return None

    assert begin("wrong") is None
    start = begin(token)
    assert consume(store, start).state == start.state


def test_separate_stores_are_isolated():
    first, _ = make_store()
    second, _ = make_store()
    start = first.start()
    assert_unusable(second, start)
    assert consume(first, start).state == start.state


def test_a_new_store_has_no_previous_transactions():
    original, _ = make_store()
    start = original.start()
    restarted, _ = make_store()
    assert_unusable(restarted, start)


@pytest.mark.parametrize("replace", [False, True])
def test_randomness_failure_preserves_existing_login(store, monkeypatch, replace):
    existing = store.start() if replace else None
    failure = Mock(side_effect=RuntimeError("no entropy"))
    monkeypatch.setattr(transactions.secrets, "token_urlsafe", failure)
    with pytest.raises(RuntimeError, match="no entropy"):
        store.start(previous_cookie=existing.correlation_cookie if existing else None)
    if existing:
        assert consume(store, existing).state == existing.state


def fixed_draws(monkeypatch, cookie):
    source = Mock(side_effect=["s" * 43, "n" * 43, cookie, "v" * 43])
    monkeypatch.setattr(transactions.secrets, "token_urlsafe", source)


@pytest.mark.parametrize("collision", ["new", "same", "other"])
def test_collision_preserves_live_transactions(store, monkeypatch, collision):
    a, b = store.start(), store.start()
    previous = None if collision == "new" else a.correlation_cookie
    cookie = a.correlation_cookie if collision == "same" else b.correlation_cookie
    fixed_draws(monkeypatch, cookie)
    with pytest.raises(RuntimeError, match="login transaction could not be created"):
        store.start(previous_cookie=previous)
    assert consume(store, a).state == a.state
    assert consume(store, b).state == b.state


def test_fresh_import_creates_no_transaction():
    code = """
from unittest.mock import patch
with patch("secrets.token_urlsafe", side_effect=AssertionError("unexpected randomness")) as rng:
    import app.auth
    store = app.auth.LoginTransactionStore()
    rng.assert_not_called()
    print(type(store).__name__)
"""
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=BACKEND_DIR, capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "LoginTransactionStore"
