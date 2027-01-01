"""Response policies for the lab gateway's browser pages and static files."""

_COMMON = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), clipboard-read=()",
}
_BASE = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; "
_DISPLAY = _BASE + "style-src 'self'; img-src 'self'; "
_INTERACTIVE = _DISPLAY + "script-src 'self'; worker-src 'none'; manifest-src 'none'; "


def _headers(policy: str, referrer: str = "no-referrer") -> dict[str, str]:
    return {**_COMMON, "Content-Security-Policy": policy, "Referrer-Policy": referrer}


ASSET_HEADERS = _headers(_BASE + "form-action 'none'")
RECOVERY_HEADERS = _headers(_DISPLAY + "form-action 'none'")
# Keep the local Keycloak redirect allowed by the existing form's meta policy.
LOGIN_HEADERS = _headers(_INTERACTIVE + "form-action 'self' http://localhost:8080", "same-origin")
DASHBOARD_HEADERS = _headers(_INTERACTIVE + "connect-src 'self'; form-action 'none'", "origin")
