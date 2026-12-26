
"""Request metadata and record builders for the ZeroTrustX PEP.

Contract v0.4.3, Sections 5, 11 and 13.

These helpers perform no network or database operations. Clock values can
be supplied by the caller to keep tests deterministic.
"""

import time
import uuid
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from app.security.errors import InvalidToken
from app.security.tokens import extract_device_trusted, extract_roles


IST = ZoneInfo("Asia/Kolkata")
TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def new_request_id() -> str:
    """Generate a UUID4 request ID as 32 lowercase hexadecimal characters."""
    return uuid.uuid4().hex


def current_hour(now: datetime | None = None) -> int:
    """Return the current hour in Asia/Kolkata (0–23)."""
    if now is None:
        now = datetime.now(IST)
    elif now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")

    return now.astimezone(IST).hour


def elapsed_ms(started: float, now: float | None = None) -> int:
    """Calculate elapsed monotonic time in whole milliseconds.

    The caller should calculate this when the terminal decision is ready,
    before the audit write and upstream forwarding.
    """
    if now is None:
        now = time.monotonic()

    return max(0, int((now - started) * 1000))


def build_trusted_input(
    claims: dict,
    *,
    resource: str,
    action: str,
    hour: int,
) -> dict:
    """Build the inner trusted policy-input object defined in Section 5.

    Identity data comes only from verified claims. Roles and device trust
    are extracted by the existing app.security functions.
    """
    username = claims.get("preferred_username")

    if not isinstance(username, str) or not username:
        raise InvalidToken()

    return {
        "subject": {
            "user": username,
            "roles": extract_roles(claims),
        },
        "resource": resource,
        "action": action,
        "context": {
            "device_trusted": extract_device_trusted(claims),
            "hour": hour,
        },
    }


def build_audit_record(
    *,
    request_id: str,
    username: str | None,
    resource: str | None,
    action: str | None,
    verdict: str,
    stage: str,
    reason: str,
    latency_ms: int,
    now: datetime | None = None,
) -> dict:
    """Build the nine audit fields required by Sections 11 and 13.

    Database-managed fields such as id, prev_hash and hash are added by
    app.audit, not by this function.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")

    return {
        "ts": now.astimezone(timezone.utc).strftime(TS_FORMAT),
        "request_id": request_id,
        "username": username,
        "resource": resource,
        "action": action,
        "verdict": verdict,
        "stage": stage,
        "reason": reason,
        "latency_ms": latency_ms,
    }
