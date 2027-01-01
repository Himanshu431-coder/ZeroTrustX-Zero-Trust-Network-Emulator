"""Fixed sign-in messages shared by the login and callback routes."""

import re
from pathlib import Path
from string import Template

_PAGE = Template((Path(__file__).parent / "templates/recovery.html").read_text(encoding="utf-8"))
_MESSAGES = {
    (403, "device not registered"): (
        "Device verification failed",
        "We couldn't verify this device. Check the device ID and registration token issued by your lab administrator.",
    ),
    (400, "csrf validation failed"): (
        "Start a new sign-in",
        "We couldn't verify where this request came from. Return to the gateway and sign in from the same browser tab.",
    ),
    (400, "login transaction invalid"): (
        "Sign-in interrupted",
        "This sign-in attempt is no longer valid. Start again from the gateway in the same browser tab.",
    ),
    (503, "identity service unavailable"): (
        "Sign-in service unavailable",
        "The gateway couldn't reach the identity service. Wait a moment, then start a new sign-in.",
    ),
    (500, "login transaction invalid"): (
        "Sign-in could not finish",
        "The gateway encountered an error. Start again from the sign-in page.",
    ),
}


def render_auth_failure(status: int, reason: str, request_id: str, *, restoring: bool = False) -> str:
    """Only known messages and a server-generated identifier reach the page."""
    if not re.fullmatch(r"[0-9a-f]{32}", request_id):
        raise ValueError("Invalid request ID")
    title, guidance = _MESSAGES[status, reason]
    if restoring:
        title = "Session check unavailable"
        guidance = "We couldn't confirm your session. Try again in a moment. If your session expires, sign in again."
    return _PAGE.substitute(
        title=title, guidance=guidance, status=status, request_id=request_id,
        action="Check session again" if restoring else "Back to sign-in",
    )
