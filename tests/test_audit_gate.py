"""Tests for the terminal PEP audit gate."""

import asyncio
import json
import threading
from datetime import datetime, timezone

import pytest

from app.api import audit_gate
from app.api.context import build_audit_record
from app.audit import writer
from app.audit.errors import CONFIRMED_ROLLBACK, INDETERMINATE, AuditWriteError


REQUEST_ID = "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d"
OTHER_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
NOW = datetime(2026, 12, 28, 10, 15, 30, 123456, tzinfo=timezone.utc)
SECRET = "lab-secret-password"


def record(**overrides):
    fields = {
        "request_id": REQUEST_ID,
        "username": "alice",
        "resource": "service-a",
        "action": "read",
        "verdict": "ALLOW",
        "stage": "policy",
        "reason": "granted by role permission",
        "latency_ms": 12,
        "now": NOW,
    }
    fields.update(overrides)
    return build_audit_record(**fields)


def denial_record():
    return record(
        username=None,
        resource=None,
        action=None,
        verdict="DENY",
        stage="token",
        reason="missing token",
        latency_ms=0,
    )


def stub_write(monkeypatch, error=None, row_id=1):
    calls = []

    def fake(record_fields):
        calls.append(record_fields)
        if error is not None:
            raise error
        return row_id

    monkeypatch.setattr(audit_gate, "write_audit", fake)
    return calls


def capture_fallback(monkeypatch):
    calls = []

    def fake(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(audit_gate, "log_audit_fallback", fake)
    return calls


def run(record_fields):
    return asyncio.run(audit_gate.record_terminal_audit(record_fields))


# Successful writes

def test_successful_write_is_reported_as_succeeded(monkeypatch):
    stub_write(monkeypatch, row_id=7)
    fallbacks = capture_fallback(monkeypatch)

    result = run(record())

    assert result.succeeded is True
    assert result.response is None
    assert fallbacks == []


def test_successful_write_passes_the_record_unchanged(monkeypatch):
    calls = stub_write(monkeypatch)
    original = record()

    run(original)

    assert calls == [original]


def test_success_attempts_exactly_one_write(monkeypatch):
    calls = stub_write(monkeypatch)

    run(record())

    assert len(calls) == 1


def test_write_runs_off_the_event_loop_thread(monkeypatch):
    caller_thread = threading.get_ident()
    seen = {}

    def fake(record_fields):
        seen["thread"] = threading.get_ident()
        return 1

    monkeypatch.setattr(audit_gate, "write_audit", fake)

    assert run(record()).succeeded is True
    assert seen["thread"] != caller_thread


# Failure responses

@pytest.mark.parametrize("outcome", [CONFIRMED_ROLLBACK, INDETERMINATE])
def test_failure_returns_503_audit_storage_unavailable(monkeypatch, outcome):
    stub_write(
        monkeypatch,
        error=AuditWriteError(outcome, "OperationalError"),
    )
    capture_fallback(monkeypatch)

    result = run(record())

    assert result.succeeded is False
    assert result.response is not None
    assert result.response.status_code == 503
    assert json.loads(result.response.body) == {
        "verdict": "DENY",
        "reason": "audit storage unavailable",
        "request_id": REQUEST_ID,
    }
    assert result.response.headers["X-Request-ID"] == REQUEST_ID


def test_failure_preserves_the_original_request_id(monkeypatch):
    stub_write(
        monkeypatch,
        error=AuditWriteError(CONFIRMED_ROLLBACK, "PoolTimeout"),
    )
    capture_fallback(monkeypatch)

    result = run(record(request_id=OTHER_ID))

    assert json.loads(result.response.body)["request_id"] == OTHER_ID
    assert result.response.headers["X-Request-ID"] == OTHER_ID


def test_denial_decision_is_also_gated(monkeypatch):
    stub_write(
        monkeypatch,
        error=AuditWriteError(CONFIRMED_ROLLBACK, "PoolTimeout"),
    )
    fallbacks = capture_fallback(monkeypatch)

    result = run(denial_record())

    assert result.succeeded is False
    assert fallbacks[0]["verdict"] == "DENY"
    assert fallbacks[0]["stage"] == "token"
    assert fallbacks[0]["reason"] == "missing token"


# Fallback logging

def test_fallback_receives_the_original_decision_fields(monkeypatch):
    stub_write(
        monkeypatch,
        error=AuditWriteError(
            INDETERMINATE,
            "TransactionResolutionUnknown",
        ),
    )
    fallbacks = capture_fallback(monkeypatch)

    run(record())

    assert fallbacks == [
        {
            "request_id": REQUEST_ID,
            "verdict": "ALLOW",
            "stage": "policy",
            "reason": "granted by role permission",
            "failure_class": "TransactionResolutionUnknown",
            "write_outcome": INDETERMINATE,
        }
    ]


@pytest.mark.parametrize(
    "outcome,failure_class",
    [
        (CONFIRMED_ROLLBACK, "IntegrityError"),
        (INDETERMINATE, "TransactionResolutionUnknown"),
        (INDETERMINATE, "ConnectionFailure"),
        (CONFIRMED_ROLLBACK, "RecordValidationError"),
    ],
)
def test_outcome_and_failure_class_are_passed_through(
    monkeypatch,
    outcome,
    failure_class,
):
    stub_write(
        monkeypatch,
        error=AuditWriteError(outcome, failure_class),
    )
    fallbacks = capture_fallback(monkeypatch)

    run(record())

    assert fallbacks[0]["write_outcome"] == outcome
    assert fallbacks[0]["failure_class"] == failure_class


def test_fallback_is_logged_exactly_once(monkeypatch):
    stub_write(
        monkeypatch,
        error=AuditWriteError(CONFIRMED_ROLLBACK, "PoolTimeout"),
    )
    fallbacks = capture_fallback(monkeypatch)

    run(record())

    assert len(fallbacks) == 1


# No retries

@pytest.mark.parametrize("outcome", [CONFIRMED_ROLLBACK, INDETERMINATE])
def test_no_retry_after_failure(monkeypatch, outcome):
    calls = stub_write(
        monkeypatch,
        error=AuditWriteError(outcome, "OperationalError"),
    )
    capture_fallback(monkeypatch)

    run(record())

    assert len(calls) == 1


# Unexpected exceptions

def test_unexpected_exception_is_not_success(monkeypatch):
    stub_write(monkeypatch, error=RuntimeError("writer defect"))
    fallbacks = capture_fallback(monkeypatch)

    result = run(record())

    assert result.succeeded is False
    assert result.response.status_code == 503
    assert fallbacks[0]["failure_class"] == "RuntimeError"
    assert fallbacks[0]["write_outcome"] == INDETERMINATE


def test_unexpected_exception_does_not_leak_its_message(monkeypatch):
    stub_write(
        monkeypatch,
        error=RuntimeError(f"dsn password={SECRET}"),
    )
    fallbacks = capture_fallback(monkeypatch)

    result = run(record())

    rendered = json.dumps(fallbacks[0]) + result.response.body.decode()
    assert SECRET not in rendered
    assert "dsn" not in rendered


def test_base_exception_is_not_swallowed(monkeypatch):
    stub_write(monkeypatch, error=KeyboardInterrupt())
    capture_fallback(monkeypatch)

    with pytest.raises(KeyboardInterrupt):
        run(record())


# Result semantics

def test_result_is_unambiguous_on_both_paths(monkeypatch):
    stub_write(monkeypatch)
    capture_fallback(monkeypatch)

    success = run(record())
    assert (success.succeeded, success.response) == (True, None)

    stub_write(
        monkeypatch,
        error=AuditWriteError(CONFIRMED_ROLLBACK, "PoolTimeout"),
    )
    failure = run(record())

    assert failure.succeeded is False
    assert failure.response is not None


def test_result_is_frozen(monkeypatch):
    stub_write(monkeypatch)
    capture_fallback(monkeypatch)

    result = run(record())

    with pytest.raises(AttributeError):
        result.succeeded = False


# Real writer without a database

def test_real_writer_without_a_pool_fails_closed(monkeypatch):
    monkeypatch.setattr(writer, "_pool", None)
    fallbacks = capture_fallback(monkeypatch)

    result = run(record())

    assert result.succeeded is False
    assert result.response.status_code == 503
    assert fallbacks[0]["failure_class"] == "PoolNotInitialized"
    assert fallbacks[0]["write_outcome"] == CONFIRMED_ROLLBACK


def test_real_writer_rejects_a_bad_record_before_any_database_work(monkeypatch):
    monkeypatch.setattr(writer, "_pool", None)
    fallbacks = capture_fallback(monkeypatch)

    result = run(record(latency_ms=-1))

    assert result.succeeded is False
    assert fallbacks[0]["failure_class"] == "RecordValidationError"
    assert fallbacks[0]["request_id"] == REQUEST_ID
