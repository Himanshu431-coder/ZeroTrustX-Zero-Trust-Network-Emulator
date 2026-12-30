"""Write one safe, unchained authentication event to stderr."""

import json
import re
import sys
from datetime import datetime, timezone

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

AUTH_EVENTS = frozenset({
    "login_csrf_failed", "login_refused", "callback_rejected", "logout_csrf_failed",
})
AUTH_REASONS = frozenset({
    "csrf validation failed", "device not registered",
    "login transaction invalid", "identity service unavailable",
})

_REQUEST_ID = re.compile(r"[0-9a-f]{32}")
_DETAILS = frozenset({
    "origin_mismatch", "unsupported_content_type", "malformed_form",
    "invalid_registration_fields", "device_not_registered",
    "correlation_missing", "correlation_invalid", "transaction_expired",
    "state_missing", "state_mismatch", "callback_parameters_invalid",
    "token_exchange_rejected", "token_response_invalid", "invalid_signature",
    "invalid_issuer", "invalid_audience", "invalid_azp", "invalid_subject",
    "invalid_expiry", "invalid_issued_at", "invalid_not_before", "invalid_nonce",
    "identity_service_unavailable", "access_token_invalid", "subject_mismatch",
    "device_not_trusted", "session_lifetime_invalid", "internal_error",
    "csrf_missing", "csrf_mismatch", "csrf_invalid",
})
_INVALID = "invalid"


def log_auth_event(
    *,
    request_id: str,
    event: str,
    reason: str,
    detail: str,
    username: str | None = None,
    now: datetime | None = None,
) -> None:
    """Record one authentication event. Callers supply a username only after verification."""
    try:
        stamp = now or datetime.now(timezone.utc)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        valid_id = isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id)
        record = {
            "ts": stamp.astimezone(timezone.utc).strftime(TS_FORMAT),
            "request_id": request_id if valid_id else _INVALID,
            "event": event if event in AUTH_EVENTS else _INVALID,
            "reason": reason if reason in AUTH_REASONS else _INVALID,
            "detail": detail if isinstance(detail, str) and detail in _DETAILS else _INVALID,
        }
        if isinstance(username, str) and username.strip():
            record["username"] = username
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except Exception:
        # Losing an event is preferable to altering the security response.
        pass
