"""Render a signed-in page using server-supplied display fields only."""

from html import escape
from math import isfinite
from pathlib import Path
from string import Template

_PAGE = Template((Path(__file__).parent / "templates/dashboard.html").read_text(encoding="utf-8"))
_LAB_LOGOUT = "http://localhost:8080/realms/ztx/protocol/openid-connect/logout?client_id=ztx-lab-device"


def render_dashboard(
    csrf_token: str, *, username: str | None = None,
    roles: list[str] | None = None, device_trusted: bool | None = None,
    expires_at: int | float | None = None, logout_url: str = _LAB_LOGOUT,
    restored: bool = False,
) -> str:
    """Use verified fields and Unix expiry seconds. The gateway enforces access."""
    if not isinstance(csrf_token, str) or not csrf_token.strip():
        raise ValueError("Missing CSRF token")
    if logout_url != _LAB_LOGOUT:
        raise ValueError("Unexpected lab logout endpoint")
    if username is not None and (not isinstance(username, str) or not username.strip()):
        raise ValueError("Invalid username")
    if roles is not None and (not isinstance(roles, list) or
                              any(not isinstance(r, str) or not r.strip() for r in roles)):
        raise ValueError("Invalid roles")
    if device_trusted is not None and type(device_trusted) is not bool:
        raise ValueError("Invalid device status")
    if expires_at is not None and (
        type(expires_at) not in (float, int) or not 0 <= expires_at < 253402300800
        or not isfinite(expires_at)
    ):
        raise ValueError("Invalid expiry")

    missing = "Unavailable"
    role_text = missing if roles is None else ", ".join(roles) or "No roles"
    return _PAGE.substitute(
        heading="Session restored" if restored else "Access gateway",
        csrf=escape(csrf_token), logout=escape(logout_url),
        username=escape(username or missing), roles=escape(role_text),
        trust={None: missing, True: "Trusted", False: "Untrusted"}[device_trusted],
        expiry="" if expires_at is None else str(expires_at),
    )
