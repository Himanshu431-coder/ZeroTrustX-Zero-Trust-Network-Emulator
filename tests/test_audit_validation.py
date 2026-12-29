"""Tests for audit-record validation"""

import pytest

from app.audit.errors import CONFIRMED_ROLLBACK, AuditWriteError
from app.audit.hashing import CONTENT_FIELDS
from app.audit.validation import ALLOWED_COMBINATIONS, validate_record


REQUEST_ID = "3f2a9c1d4e5b6a7f8c9d0e1f2a3b4c5d"
TS = "2026-12-18T10:15:30.123456Z"

ALLOW_RECORD = {
    "ts": TS,
    "request_id": REQUEST_ID,
    "username": "alice",
    "resource": "service-a",
    "action": "read",
    "verdict": "ALLOW",
    "stage": "policy",
    "reason": "granted by role permission",
    "latency_ms": 12,
}

PRE_AUTH_RECORD = {
    "ts": TS,
    "request_id": REQUEST_ID,
    "username": None,
    "resource": None,
    "action": None,
    "verdict": "DENY",
    "stage": "token",
    "reason": "missing token",
    "latency_ms": 0,
}


def rejected(record):
    with pytest.raises(AuditWriteError) as excinfo:
        validate_record(record)

    assert excinfo.value.outcome == CONFIRMED_ROLLBACK
    assert excinfo.value.failure_class == "RecordValidationError"


def test_allow_record_accepted():
    validate_record(ALLOW_RECORD)


def test_pre_auth_record_with_nulls_accepted():
    validate_record(PRE_AUTH_RECORD)


@pytest.mark.parametrize("reason,verdict,stage", sorted(ALLOWED_COMBINATIONS))
def test_all_thirteen_contract_combinations_accepted(reason, verdict, stage):
    record = dict(
        ALLOW_RECORD,
        reason=reason,
        verdict=verdict,
        stage=stage,
    )
    validate_record(record)


def test_allowlist_has_exactly_thirteen_entries():
    assert len(ALLOWED_COMBINATIONS) == 13


@pytest.mark.parametrize("missing", CONTENT_FIELDS)
def test_missing_field_rejected(missing):
    record = {key: value for key, value in ALLOW_RECORD.items() if key != missing}
    rejected(record)


@pytest.mark.parametrize(
    "extra",
    [
        {"id": 1},
        {"prev_hash": "0" * 64},
        {"hash": "0" * 64},
        {"x": 1},
    ],
)
def test_extra_field_rejected(extra):
    rejected(dict(ALLOW_RECORD, **extra))


@pytest.mark.parametrize("value", [None, [], "record", 42])
def test_non_dict_rejected(value):
    rejected(value)


@pytest.mark.parametrize("field", ["ts", "request_id", "verdict", "stage", "reason"])
@pytest.mark.parametrize("value", [None, 1, True, []])
def test_required_string_fields_reject_non_strings(field, value):
    rejected(dict(ALLOW_RECORD, **{field: value}))


@pytest.mark.parametrize("field", ["username", "resource", "action"])
@pytest.mark.parametrize("value", [1, True, [], {}])
def test_nullable_fields_reject_non_string_non_none(field, value):
    rejected(dict(ALLOW_RECORD, **{field: value}))


@pytest.mark.parametrize("field", ["username", "resource", "action"])
def test_nullable_fields_accept_none(field):
    validate_record(dict(ALLOW_RECORD, **{field: None}))


@pytest.mark.parametrize(
    "ts",
    [
        "2026-12-18T10:15:30.123456",
        "2026-12-18T10:15:30.123Z",
        "2026-12-18 10:15:30.123456Z",
        "2026-12-18T10:15:30Z",
        "2026-13-18T10:15:30.123456Z",
        "2026-12-32T10:15:30.123456Z",
        "2026-12-18T25:15:30.123456Z",
        "2026-12-18T10:15:30.123456+00:00",
        "",
    ],
)
def test_bad_timestamp_rejected(ts):
    rejected(dict(ALLOW_RECORD, ts=ts))


def test_non_ascii_digits_in_timestamp_rejected():
    ts = "\u0662\u0660\u0662\u0666-12-18T10:15:30.123456Z"
    rejected(dict(ALLOW_RECORD, ts=ts))


def test_non_ascii_digits_in_request_id_rejected():
    rejected(dict(ALLOW_RECORD, request_id="\u0662" * 32))


@pytest.mark.parametrize(
    "request_id",
    [
        "",
        "a" * 31,
        "a" * 33,
        "A" * 32,
        "z" * 32,
        REQUEST_ID + "\n",
        "3f2a9c1d-4e5b-6a7f-8c9d-0e1f2a3b4c5d",
    ],
)
def test_bad_request_id_rejected(request_id):
    rejected(dict(ALLOW_RECORD, request_id=request_id))


@pytest.mark.parametrize("latency", [True, False, -1, 1.5, "12", None])
def test_bad_latency_rejected(latency):
    rejected(dict(ALLOW_RECORD, latency_ms=latency))


@pytest.mark.parametrize("latency", [0, 1, 500])
def test_non_negative_int_latency_accepted(latency):
    validate_record(dict(ALLOW_RECORD, latency_ms=latency))


@pytest.mark.parametrize(
    "reason",
    [
        "audit storage unavailable",
        "upstream connection error",
        "upstream timeout",
        "device not registered",
        "login transaction invalid",
        "not a contract reason",
    ],
)
def test_non_chainable_reasons_rejected(reason):
    rejected(dict(ALLOW_RECORD, reason=reason, verdict="DENY", stage="unavailable"))


@pytest.mark.parametrize(
    "reason,verdict,stage",
    [
        ("granted by role permission", "DENY", "policy"),
        ("granted by role permission", "ALLOW", "context"),
        ("untrusted device", "DENY", "policy"),
        ("missing token", "ALLOW", "token"),
        ("session not active", "DENY", "token"),
        ("policy evaluation error", "DENY", "policy"),
    ],
)
def test_mismatched_combinations_rejected(reason, verdict, stage):
    rejected(dict(ALLOW_RECORD, reason=reason, verdict=verdict, stage=stage))


def test_validation_error_carries_no_record_values():
    with pytest.raises(AuditWriteError) as excinfo:
        validate_record(dict(ALLOW_RECORD, latency_ms=-1))

    error_text = f"{excinfo.value!r} {excinfo.value} {excinfo.value.args}"
    assert "alice" not in error_text
    assert REQUEST_ID not in error_text