"""Public WEB-5 entry page and explicit, read-only asset list."""

from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse

from app.web import render_device_login_page

_STATIC = Path(__file__).resolve().parents[1] / "web" / "static"
_ASSETS = {
    "styles.css": "text/css",
    "login.js": "text/javascript",
    "dashboard.css": "text/css",
    "dashboard.js": "text/javascript",
    "ztx.svg": "image/svg+xml",
}
_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def register_web_routes(application: FastAPI) -> None:
    """Read packaged assets once. Never resolve a client-provided filesystem path."""
    landing = render_device_login_page()
    assets = {name: (_STATIC / name).read_bytes() for name in _ASSETS}

    @application.get("/")
    async def home() -> HTMLResponse:
        return HTMLResponse(landing, headers={**_HEADERS, "Referrer-Policy": "same-origin"})

    @application.get("/favicon.ico")
    async def favicon() -> Response:
        return Response(assets["ztx.svg"], headers=_HEADERS, media_type="image/svg+xml")

    @application.get("/static/{asset:path}")
    async def static_asset(asset: str) -> Response:
        if asset not in assets:
            return Response(status_code=404, headers=_HEADERS)
        return Response(assets[asset], headers=_HEADERS, media_type=_ASSETS[asset])
