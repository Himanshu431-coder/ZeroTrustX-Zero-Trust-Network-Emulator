"""Render the public device verification page."""

from pathlib import Path

_LOGIN = Path(__file__).resolve().parent / "templates" / "login.html"


def render_device_login_page(*, login_failed: bool = False) -> str:
    """Show only a fixed recovery message when the gateway reports a failure."""
    page = _LOGIN.read_text(encoding="utf-8")
    if login_failed:
        return page.replace('role="alert" hidden', 'role="alert"', 1)
    return page
