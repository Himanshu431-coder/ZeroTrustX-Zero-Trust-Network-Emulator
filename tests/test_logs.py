"""Tests for PEP structured operational logging."""

import json
import re
import sys
from datetime import datetime, timedelta, timezone

import pytest

from app.api.forwarding import UpstreamTimeoutError
from app.api.logs import (
    AUDIT_FALLBACK_EVENT,
    UPSTREAM_FAILURE_EVENT,
    log_audit_fallback,
    log_upstream_failure,
)
from app.audit.errors import AuditWriteError


REQUEST_ID = "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d"
OTHER_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
NOW = datetime(2026, 12, 28, 10, 15, 30, 123456, tzinfo=timezone.utc)
TS = "2026-12-28T10:15:30.123456Z"

SECRET = "lab-secret-password"
TOKEN_LIKE = "eyJhbGciOiJSUzI1NiJ9.payload.signature"
INVALID = "invalid"

AUDIT_ARGS = {
    "request_id": REQUEST_ID,
    "verdict": "ALLOW",
    "stage": "policy",
    "reason": "granted by role permission",
    "failure_class": "OperationalError",
    "write_outcome": "indeterminate",
    "now": NOW,
}

AUDIT_KEYS = {
    "ts", "event", "request_id", "verdict",
    "stage", "reason", "failure_class", "write_outcome",
}
UPSTREAM_KEYS = {"ts", "event", "request_id", "reason", "status"}


class BrokenStream:
    """Simulate an unavailable stderr stream."""

    def __init__(self, error):
        self._error = error

    def write(self, _text):
        raise self._error

    def flush(self):
        raise self._error


def single_record(capsys):
    captured = capsys.readouterr()
    assert captured.out == ""

    lines = captured.err.splitlines()
    assert len(lines) == 1
    return json.loads(lines[0])


def assert_no_secrets(raw):
    assert SECRET not in raw
    assert TOKEN_LIKE not in raw


# Exact event records

def test_audit_fallback_record_is_exact(capsys):
    log_audit_fallback(**AUDIT_ARGS)

    assert single_record(capsys) == {
        "ts": TS,
        "event": AUDIT_FALLBACK_EVENT,
        "request_id": REQUEST_ID,
        "verdict": "ALLOW",
        "stage": "policy",
        "reason": "granted by role permission",
        "failure_class": "OperationalError",
        "write_outcome": "indeterminate",
    }


def test_upstream_connection_failure_record_is_exact(capsys):
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream connection error",
        status=502,
        now=NOW,
    )

    assert single_record(capsys) == {
        "ts": TS,
        "event": UPSTREAM_FAILURE_EVENT,
        "request_id": REQUEST_ID,
        "reason": "upstream connection error",
        "status": 502,
    }


def test_upstream_timeout_record_is_exact(capsys):
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream timeout",
        status=504,
        now=NOW,
    )

    assert single_record(capsys) == {
        "ts": TS,
        "event": UPSTREAM_FAILURE_EVENT,
        "request_id": REQUEST_ID,
        "reason": "upstream timeout",
        "status": 504,
    }


def test_request_id_is_preserved_by_both_events(capsys):
    log_audit_fallback(**{**AUDIT_ARGS, "request_id": OTHER_ID})
    log_upstream_failure(
        request_id=OTHER_ID,
        reason="upstream timeout",
        status=504,
        now=NOW,
    )

    records = [
        json.loads(line)
        for line in capsys.readouterr().err.splitlines()
    ]
    assert [record["request_id"] for record in records] == [OTHER_ID, OTHER_ID]


@pytest.mark.parametrize("write_outcome", ["confirmed_rollback", "indeterminate"])
def test_write_outcome_is_preserved(capsys, write_outcome):
    log_audit_fallback(**{**AUDIT_ARGS, "write_outcome": write_outcome})
    assert single_record(capsys)["write_outcome"] == write_outcome


def test_denial_outcome_is_recorded(capsys):
    log_audit_fallback(
        **{
            **AUDIT_ARGS,
            "verdict": "DENY",
            "stage": "token",
            "reason": "missing token",
            "failure_class": "PoolTimeout",
            "write_outcome": "confirmed_rollback",
        }
    )

    record = single_record(capsys)
    assert (record["verdict"], record["stage"], record["reason"]) == (
        "DENY",
        "token",
        "missing token",
    )


# Request ID validation

@pytest.mark.parametrize(
    "bad_id",
    [
        REQUEST_ID + "\ninjected",
        REQUEST_ID + "\r\nX-Injected: 1",
        REQUEST_ID.upper(),
        "a" * 31,
        "a" * 33,
        "z" * 32,
        TOKEN_LIKE,
        SECRET,
        "",
        None,
        42,
        [],
    ],
)
def test_invalid_request_id_is_never_logged(capsys, bad_id):
    log_audit_fallback(**{**AUDIT_ARGS, "request_id": bad_id})

    raw = capsys.readouterr().err
    record = json.loads(raw)

    assert record["request_id"] == INVALID
    assert_no_secrets(raw)
    assert "injected" not in raw
    assert raw.count("\n") == 1


def test_invalid_request_id_in_upstream_event_is_sanitized(capsys):
    log_upstream_failure(
        request_id=TOKEN_LIKE,
        reason="upstream timeout",
        status=504,
        now=NOW,
    )

    raw = capsys.readouterr().err
    assert json.loads(raw)["request_id"] == INVALID
    assert_no_secrets(raw)


# Contract value validation

@pytest.mark.parametrize(
    "bad",
    ["allow", "PERMIT", "", None, 1, [], SECRET],
)
def test_invalid_verdict_is_sanitized(capsys, bad):
    log_audit_fallback(**{**AUDIT_ARGS, "verdict": bad})

    raw = capsys.readouterr().err
    assert json.loads(raw)["verdict"] == INVALID
    assert_no_secrets(raw)


@pytest.mark.parametrize(
    "bad",
    ["network", "audit", "", None, 7, {}, SECRET],
)
def test_invalid_stage_is_sanitized(capsys, bad):
    log_audit_fallback(**{**AUDIT_ARGS, "stage": bad})

    raw = capsys.readouterr().err
    assert json.loads(raw)["stage"] == INVALID
    assert_no_secrets(raw)


@pytest.mark.parametrize(
    "bad",
    [
        "audit storage unavailable",
        "upstream connection error",
        "upstream timeout",
        "device not registered",
        "login transaction invalid",
        f"INSERT INTO audit_log {TOKEN_LIKE}",
        "OperationalError('server closed the connection unexpectedly')",
        "caf\u00e9",
        "",
        None,
        42,
        [],
    ],
)
def test_invalid_reason_is_sanitized(capsys, bad):
    log_audit_fallback(**{**AUDIT_ARGS, "reason": bad})

    raw = capsys.readouterr().err
    assert json.loads(raw)["reason"] == INVALID
    assert_no_secrets(raw)
    assert "INSERT" not in raw
    assert "server closed" not in raw


@pytest.mark.parametrize(
    "bad",
    ["rollback", "committed", "", None, 1, [], SECRET],
)
def test_invalid_write_outcome_is_sanitized(capsys, bad):
    log_audit_fallback(**{**AUDIT_ARGS, "write_outcome": bad})

    raw = capsys.readouterr().err
    assert json.loads(raw)["write_outcome"] == INVALID
    assert_no_secrets(raw)


@pytest.mark.parametrize(
    "bad",
    [
        f"connection failed password={SECRET}",
        f"INSERT INTO audit_log {TOKEN_LIKE}",
        "OperationalError('server closed')",
        "has spaces",
        "",
        None,
        42,
        [],
    ],
)
def test_failure_class_message_is_never_logged(capsys, bad):
    log_audit_fallback(**{**AUDIT_ARGS, "failure_class": bad})

    raw = capsys.readouterr().err
    assert json.loads(raw)["failure_class"] == INVALID
    assert_no_secrets(raw)
    assert "INSERT" not in raw
    assert "server closed" not in raw


def test_all_fields_invalid_still_produces_one_safe_line(capsys):
    log_audit_fallback(
        request_id=[],
        verdict=[],
        stage=[],
        reason=[],
        failure_class=[],
        write_outcome=[],
        now=NOW,
    )

    raw = capsys.readouterr().err
    record = json.loads(raw)

    assert set(record) == AUDIT_KEYS
    for name in AUDIT_KEYS - {"ts", "event"}:
        assert record[name] == INVALID
    assert raw.count("\n") == 1


def test_output_is_always_ascii(capsys):
    log_audit_fallback(**{**AUDIT_ARGS, "reason": "caf\u00e9"})
    assert capsys.readouterr().err.isascii()


# Upstream reason and status validation

@pytest.mark.parametrize(
    "reason,status",
    [
        ("upstream connection error", 504),
        ("upstream timeout", 502),
        ("upstream connection error", 200),
        ("upstream timeout", 504.0),
        ("upstream timeout", True),
        ("upstream timeout", "504"),
        ("policy evaluation error", 503),
        ("audit storage unavailable", 503),
        (TOKEN_LIKE, 502),
        ("", 502),
        (None, 502),
        ([], 502),
    ],
)
def test_invalid_upstream_combination_is_omitted(capsys, reason, status):
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason=reason,
        status=status,
        now=NOW,
    )

    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == ""


# Event separation and field allowlists

def test_events_are_separate_and_allowlisted(capsys):
    log_audit_fallback(**AUDIT_ARGS)
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream timeout",
        status=504,
        now=NOW,
    )

    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 2

    first, second = (json.loads(line) for line in lines)
    assert first["event"] == AUDIT_FALLBACK_EVENT
    assert second["event"] == UPSTREAM_FAILURE_EVENT
    assert set(first) == AUDIT_KEYS
    assert set(second) == UPSTREAM_KEYS


def test_one_call_writes_exactly_one_line(capsys):
    log_audit_fallback(**AUDIT_ARGS)
    assert capsys.readouterr().err.count("\n") == 1


def test_no_extra_fields_can_reach_output(capsys):
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream timeout",
        status=504,
        now=NOW,
    )

    record = single_record(capsys)
    assert set(record) == UPSTREAM_KEYS
    assert "password" not in record
    assert "token" not in record
    assert "detail" not in record


# Timestamp handling

def test_naive_datetime_is_treated_as_utc(capsys):
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream timeout",
        status=504,
        now=datetime(2026, 12, 28, 10, 15, 30, 123456),
    )

    assert single_record(capsys)["ts"] == TS


def test_non_utc_aware_datetime_is_converted(capsys):
    ist = timezone(timedelta(hours=5, minutes=30))
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream timeout",
        status=504,
        now=datetime(2026, 12, 28, 15, 45, 30, 123456, tzinfo=ist),
    )

    assert single_record(capsys)["ts"] == TS


def test_default_timestamp_has_contract_shape(capsys):
    log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream timeout",
        status=504,
    )

    assert re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
        single_record(capsys)["ts"],
    )


# Logging failures must not change the application outcome

@pytest.mark.parametrize(
    "error",
    [
        OSError("stderr unavailable"),
        ValueError("I/O on closed file"),
    ],
)
def test_logging_io_failure_is_silent(monkeypatch, error):
    monkeypatch.setattr(sys, "stderr", BrokenStream(error))

    assert log_audit_fallback(**AUDIT_ARGS) is None
    assert log_upstream_failure(
        request_id=REQUEST_ID,
        reason="upstream timeout",
        status=504,
        now=NOW,
    ) is None


def test_logging_failure_does_not_mask_upstream_error(monkeypatch):
    monkeypatch.setattr(
        sys,
        "stderr",
        BrokenStream(OSError("stderr unavailable")),
    )

    def handler():
        try:
            raise UpstreamTimeoutError()
        except UpstreamTimeoutError as exc:
            log_upstream_failure(
                request_id=REQUEST_ID,
                reason=exc.reason,
                status=exc.status,
                now=NOW,
            )
            raise

    with pytest.raises(UpstreamTimeoutError) as excinfo:
        handler()

    assert excinfo.value.status == 504
    assert excinfo.value.reason == "upstream timeout"


def test_logging_failure_does_not_mask_audit_error(monkeypatch):
    monkeypatch.setattr(
        sys,
        "stderr",
        BrokenStream(OSError("stderr unavailable")),
    )

    def handler():
        try:
            raise AuditWriteError(
                "indeterminate",
                "TransactionResolutionUnknown",
            )
        except AuditWriteError as exc:
            log_audit_fallback(
                request_id=REQUEST_ID,
                verdict="ALLOW",
                stage="policy",
                reason="granted by role permission",
                failure_class=exc.failure_class,
                write_outcome=exc.outcome,
                now=NOW,
            )
            raise

    with pytest.raises(AuditWriteError) as excinfo:
        handler()

    assert excinfo.value.outcome == "indeterminate"
    assert excinfo.value.failure_class == "TransactionResolutionUnknown"
