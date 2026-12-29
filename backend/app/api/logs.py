"""Structured PEP operational logs for"""

import json
import re
import sys
from datetime import datetime, timezone

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

AUDIT_FALLBACK_EVENT = "audit_write_failed"
UPSTREAM_FAILURE_EVENT = "upstream_failure"

_EVENT_FIELDS = {
    AUDIT_FALLBACK_EVENT: (
        "request_id", "verdict", "stage", "reason",
        "failure_class", "write_outcome",
    ),
    UPSTREAM_FAILURE_EVENT: ("request_id", "reason", "status"),
}

_VERDICTS = frozenset({"ALLOW", "DENY"})
_STAGES = frozenset({"token", "revocation", "policy", "context", "unavailable"})
_REASONS = frozenset({
    "granted by role permission",
    "no rule grants this action (deny by default)",
    "untrusted device",
    "outside access window",
    "unknown resource or method",
    "missing token",
    "invalid token",
    "token expired",
    "csrf validation failed",
    "session not active",
    "identity service unavailable",
    "policy engine unavailable",
    "policy evaluation error",
})
_WRITE_OUTCOMES = frozenset({"confirmed_rollback", "indeterminate"})
_UPSTREAM_STATUS = {
    "upstream connection error": 502,
    "upstream timeout": 504,
}

_REQUEST_ID = re.compile(r"[0-9a-f]{32}")
_LABEL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_INVALID = "invalid"


def log_audit_fallback(
    *,
    request_id: str,
    verdict: str,
    stage: str,
    reason: str,
    failure_class: str,
    write_outcome: str,
    now: datetime | None = None,
) -> None:
    """Log the intended decision when the audit write fails."""
    _emit(
        AUDIT_FALLBACK_EVENT,
        {
            "request_id": _matching(request_id, _REQUEST_ID),
            "verdict": _member(verdict, _VERDICTS),
            "stage": _member(stage, _STAGES),
            "reason": _member(reason, _REASONS),
            "failure_class": _matching(failure_class, _LABEL),
            "write_outcome": _member(write_outcome, _WRITE_OUTCOMES),
        },
        now,
    )


def log_upstream_failure(
    *,
    request_id: str,
    reason: str,
    status: int,
    now: datetime | None = None,
) -> None:
    """Log an upstream failure after an ALLOW has been audited."""
    if (
        not isinstance(reason, str)
        or isinstance(status, bool)
        or not isinstance(status, int)
        or _UPSTREAM_STATUS.get(reason) != status
    ):
        return

    _emit(
        UPSTREAM_FAILURE_EVENT,
        {
            "request_id": _matching(request_id, _REQUEST_ID),
            "reason": reason,
            "status": status,
        },
        now,
    )


def _member(value, allowed: frozenset) -> str:
    return value if isinstance(value, str) and value in allowed else _INVALID


def _matching(value, pattern: re.Pattern) -> str:
    return value if isinstance(value, str) and pattern.fullmatch(value) else _INVALID


def _emit(event: str, fields: dict, now: datetime | None) -> None:
    try:
        record = {"ts": _timestamp(now), "event": event}
        for name in _EVENT_FIELDS[event]:
            record[name] = fields[name]

        line = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except Exception:
        # Logging must never change the request outcome.
        pass


def _timestamp(now: datetime | None) -> str:
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    return now.astimezone(timezone.utc).strftime(TS_FORMAT)
