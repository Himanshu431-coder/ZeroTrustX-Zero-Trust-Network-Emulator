"""Validation of the nine-field audit record"""

import re
from datetime import datetime

from app.audit.errors import CONFIRMED_ROLLBACK, AuditWriteError
from app.audit.hashing import CONTENT_FIELDS


_TS = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z"
)
_REQUEST_ID = re.compile(r"[0-9a-f]{32}")
_TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

_REQUIRED_STR = ("ts", "request_id", "verdict", "stage", "reason")
_NULLABLE_STR = ("username", "resource", "action")

ALLOWED_COMBINATIONS = frozenset({
    ("granted by role permission", "ALLOW", "policy"),
    ("no rule grants this action (deny by default)", "DENY", "policy"),
    ("unknown resource or method", "DENY", "policy"),
    ("untrusted device", "DENY", "context"),
    ("outside access window", "DENY", "context"),
    ("missing token", "DENY", "token"),
    ("invalid token", "DENY", "token"),
    ("token expired", "DENY", "token"),
    ("csrf validation failed", "DENY", "token"),
    ("session not active", "DENY", "revocation"),
    ("identity service unavailable", "DENY", "unavailable"),
    ("policy engine unavailable", "DENY", "unavailable"),
    ("policy evaluation error", "DENY", "unavailable"),
})


def validate_record(record_fields: dict) -> None:
    if not isinstance(record_fields, dict) or set(record_fields) != set(CONTENT_FIELDS):
        raise _invalid()

    for name in _REQUIRED_STR:
        if not isinstance(record_fields[name], str):
            raise _invalid()

    for name in _NULLABLE_STR:
        value = record_fields[name]
        if value is not None and not isinstance(value, str):
            raise _invalid()

    ts = record_fields["ts"]
    if not _TS.fullmatch(ts):
        raise _invalid()

    try:
        datetime.strptime(ts, _TS_FORMAT)
    except ValueError:
        raise _invalid() from None

    if not _REQUEST_ID.fullmatch(record_fields["request_id"]):
        raise _invalid()

    latency = record_fields["latency_ms"]
    if isinstance(latency, bool) or not isinstance(latency, int) or latency < 0:
        raise _invalid()

    combination = (
        record_fields["reason"],
        record_fields["verdict"],
        record_fields["stage"],
    )

    if combination not in ALLOWED_COMBINATIONS:
        raise _invalid()


def _invalid() -> AuditWriteError:
    return AuditWriteError(CONFIRMED_ROLLBACK, "RecordValidationError")