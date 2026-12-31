"""Authenticate, map, evaluate and audit a protected request before forwarding."""

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from fastapi import Request
from fastapi.responses import JSONResponse

from app.api.audit_gate import record_terminal_audit
from app.api.authentication import AuthenticationFailure, authenticate_request
from app.api.context import (
    build_audit_record,
    build_trusted_input,
    current_hour,
    elapsed_ms,
    new_request_id,
)
from app.api.responses import deny_response
from app.mapping import map_request
from app.pa import EnforcementDirective, request_access
from app.security.errors import InvalidToken

if TYPE_CHECKING:
    from app.api.main import Runtime

OUTBOUND_TIMEOUT_SECONDS = 2.0
UNKNOWN_MAPPING = "unknown resource or method"
EVALUATION_ERROR = "policy evaluation error"
INVALID_TOKEN = "invalid token"

# Only the PA's own denial outcomes are valid here.
_DENIALS = (
    ("DENY", 403, "context", "untrusted device"),
    ("DENY", 403, "context", "outside access window"),
    ("DENY", 403, "policy", "no rule grants this action (deny by default)"),
    ("UNAVAILABLE", 503, "unavailable", "policy engine unavailable"),
    ("UNAVAILABLE", 503, "unavailable", EVALUATION_ERROR),
)


@dataclass(frozen=True)
class EnforcementResult:
    """Return either an audited upstream or a terminal response."""

    request_id: str
    upstream: str | None
    response: JSONResponse | None

    def __post_init__(self) -> None:
        if (self.upstream is None) == (self.response is None):
            raise ValueError("expected exactly one upstream or response")


@dataclass(frozen=True)
class _Decision:
    status: int
    stage: str
    reason: str
    username: str | None
    resource: str | None = None
    action: str | None = None
    upstream: str | None = None


async def enforce_request(
    request: Request, *, service: str, runtime: "Runtime"
) -> EnforcementResult:
    """Measure decision time and await the single terminal audit attempt."""
    request_id = new_request_id()
    started = time.monotonic()
    decision = await _decide(request, service, runtime)
    record = build_audit_record(
        request_id=request_id,
        username=decision.username,
        resource=decision.resource,
        action=decision.action,
        verdict="ALLOW" if decision.upstream is not None else "DENY",
        stage=decision.stage,
        reason=decision.reason,
        latency_ms=elapsed_ms(started),
    )
    gate = await record_terminal_audit(record)
    if gate.succeeded is not True:
        return EnforcementResult(request_id, None, gate.response)
    if decision.upstream is not None:
        return EnforcementResult(request_id, decision.upstream, None)

    response = deny_response(
        status=decision.status, reason=decision.reason, request_id=request_id
    )
    return EnforcementResult(request_id, None, response)


async def _decide(request: Request, service: str, runtime: "Runtime") -> _Decision:
    try:
        claims = await authenticate_request(request, runtime=runtime)
    except AuthenticationFailure as exc:
        return _Decision(exc.status, exc.stage, exc.reason, exc.username)

    username = claims["preferred_username"]
    resource, action = map_request(service, request.method)
    if resource is None or action is None:
        return _Decision(403, "policy", UNKNOWN_MAPPING, username, resource, action)

    try:
        trusted_input = build_trusted_input(
            claims, resource=resource, action=action, hour=current_hour()
        )
    except InvalidToken:
        return _Decision(401, "token", INVALID_TOKEN, username, resource, action)

    directive = await request_access(
        trusted_input,
        http=runtime.policy_http,
        decision_url=runtime.settings.opa_decision_url,
        timeout_seconds=OUTBOUND_TIMEOUT_SECONDS,
    )
    return _from_directive(directive, username=username, resource=resource, action=action)


def _from_directive(
    directive: EnforcementDirective, *, username: str, resource: str, action: str
) -> _Decision:
    """Fail closed if the PA returns an inconsistent directive."""
    if isinstance(directive, EnforcementDirective) and type(directive.status) is int:
        outcome = (directive.effect, directive.status, directive.stage, directive.reason)
        if outcome == ("PERMIT", 200, "policy", "granted by role permission"):
            if directive.upstream == resource:
                return _Decision(
                    200, "policy", directive.reason, username, resource, action, upstream=resource
                )
        elif directive.upstream is None and outcome in _DENIALS:
            return _Decision(
                directive.status, directive.stage, directive.reason, username, resource, action
            )
    return _Decision(503, "unavailable", EVALUATION_ERROR, username, resource, action)
