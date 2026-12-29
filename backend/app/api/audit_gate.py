"""Terminal audit gate for the PEP."""

from dataclasses import dataclass

from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.api.logs import log_audit_fallback
from app.api.responses import deny_response
from app.audit.errors import INDETERMINATE, AuditWriteError
from app.audit.writer import write_audit

AUDIT_UNAVAILABLE = "audit storage unavailable"


@dataclass(frozen=True)
class AuditGateResult:
    """Result of one audit attempt.

    A false succeeded value means success was not confirmed. An indeterminate
    COMMIT might already have created the audit row.
    """

    succeeded: bool
    response: JSONResponse | None


async def record_terminal_audit(record_fields: dict) -> AuditGateResult:
    """Attempt one audit write for an already-decided terminal outcome."""
    request_id = record_fields["request_id"]
    verdict = record_fields["verdict"]
    stage = record_fields["stage"]
    reason = record_fields["reason"]

    try:
        await run_in_threadpool(write_audit, record_fields)
    except AuditWriteError as exc:
        return _failed(
            request_id,
            verdict,
            stage,
            reason,
            exc.failure_class,
            exc.outcome,
        )
    except Exception as exc:
        return _failed(
            request_id,
            verdict,
            stage,
            reason,
            type(exc).__name__,
            INDETERMINATE,
        )

    return AuditGateResult(succeeded=True, response=None)


def _failed(
    request_id: str,
    verdict: str,
    stage: str,
    reason: str,
    failure_class: str,
    write_outcome: str,
) -> AuditGateResult:
    """Log one fallback event and return the fail-closed 503 response."""
    log_audit_fallback(
        request_id=request_id,
        verdict=verdict,
        stage=stage,
        reason=reason,
        failure_class=failure_class,
        write_outcome=write_outcome,
    )

    return AuditGateResult(
        succeeded=False,
        response=deny_response(
            status=503,
            reason=AUDIT_UNAVAILABLE,
            request_id=request_id,
        ),
    )
