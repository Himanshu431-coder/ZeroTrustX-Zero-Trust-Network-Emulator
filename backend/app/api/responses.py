"""JSON error responses for protected API requests.

Contract v0.4.3, Section 10.

Response construction only. The caller supplies the status code,
reason and request ID. This module does not make access decisions.
"""

import re

from fastapi.responses import JSONResponse


# Contract Section 11: 32 lowercase hexadecimal characters.
_REQUEST_ID = re.compile(r"[0-9a-f]{32}")


def deny_response(*, status: int, reason: str, request_id: str) -> JSONResponse:
    """Build the standard three-field DENY response."""
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise ValueError("request_id must be 32 lowercase hex characters")

    return JSONResponse(
        status_code=status,
        content={
            "verdict": "DENY",
            "reason": reason,
            "request_id": request_id,
        },
        headers={"X-Request-ID": request_id},
    )