"""Public page renderers for the ZeroTrustX gateway."""

from .pages import render_device_login_page


from .dashboard import render_dashboard

__all__ = ["render_device_login_page", "render_dashboard"]
