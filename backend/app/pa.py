"""Validate OPA decisions and return PEP enforcement directives."""

from dataclasses import dataclass
from types import MappingProxyType

import httpx

from app.policy import PolicyTransportError, query_opa

_ENGINE_UNAVAILABLE = "policy engine unavailable"
_EVALUATION_ERROR = "policy evaluation error"

_AVAILABILITY_STATUSES = frozenset({408, 502, 503, 504})

# reason -> (expected allow, effect, status, stage)
_DECISIONS = MappingProxyType({
    "granted by role permission": (True, "PERMIT", 200, "policy"),
    "untrusted device": (False, "DENY", 403, "context"),
    "outside access window": (False, "DENY", 403, "context"),
    "no rule grants this action (deny by default)": (False, "DENY", 403, "policy"),
})


@dataclass(frozen=True)
class EnforcementDirective:
    """The instruction the PEP enforces and audits."""

    effect: str
    upstream: str | None
    status: int
    reason: str
    stage: str


async def request_access(
    trusted_input: dict,
    *,
    http: httpx.AsyncClient,
    decision_url: str,
    timeout_seconds: float,
) -> EnforcementDirective:
    """Query OPA once and return a strictly validated directive."""
    try:
        response = await query_opa(
            http,
            decision_url=decision_url,
            trusted_input=trusted_input,
            timeout_seconds=timeout_seconds,
        )
    except PolicyTransportError:
        return _unavailable(_ENGINE_UNAVAILABLE)

    if response.status_code in _AVAILABILITY_STATUSES:
        return _unavailable(_ENGINE_UNAVAILABLE)
    if response.status_code != 200:
        return _unavailable(_EVALUATION_ERROR)

    try:
        body = response.json()
    except (ValueError, RecursionError):
        return _unavailable(_EVALUATION_ERROR)
    if not isinstance(body, dict):
        return _unavailable(_EVALUATION_ERROR)

    errors = body.get("errors", [])
    if not isinstance(errors, list) or errors:
        return _unavailable(_EVALUATION_ERROR)

    result = body.get("result")
    if not isinstance(result, dict):
        return _unavailable(_EVALUATION_ERROR)

    allow = result.get("allow")
    reason = result.get("reason")
    if not isinstance(reason, str) or reason not in _DECISIONS:
        return _unavailable(_EVALUATION_ERROR)

    expected_allow, effect, status, stage = _DECISIONS[reason]
    # Identity rejects numeric 0 and 1 as well as mismatched booleans.
    if allow is not expected_allow:
        return _unavailable(_EVALUATION_ERROR)

    upstream = trusted_input["resource"] if effect == "PERMIT" else None
    return EnforcementDirective(
        effect=effect, upstream=upstream, status=status, reason=reason, stage=stage
    )


def _unavailable(reason: str) -> EnforcementDirective:
    return EnforcementDirective(
        effect="UNAVAILABLE",
        upstream=None,
        status=503,
        reason=reason,
        stage="unavailable",
    )
