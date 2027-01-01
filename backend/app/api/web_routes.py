"""Session-aware gateway entry page and explicit, read-only asset list."""

from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse

from app.api.authentication import AuthenticationFailure, _single_session_cookie, authenticate_request
from app.api.context import new_request_id
from app.auth.sessions import SessionError
from app.browser_headers import ASSET_HEADERS, DASHBOARD_HEADERS, LOGIN_HEADERS, RECOVERY_HEADERS
from app.security.errors import InvalidToken
from app.security.tokens import extract_device_trusted, extract_roles
from app.web import render_dashboard, render_device_login_page
from app.web.recovery import render_auth_failure

_STATIC = Path(__file__).resolve().parents[1] / "web" / "static"
_ASSETS = {
    "recovery.css": "text/css",
    "styles.css": "text/css",
    "login.js": "text/javascript",
    "dashboard.css": "text/css",
    "dashboard.js": "text/javascript",
    "ztx.svg": "image/svg+xml",
}


def register_web_routes(application: FastAPI) -> None:
    """Read packaged assets once. Never resolve a client-provided filesystem path."""
    landing = render_device_login_page()
    assets = {name: (_STATIC / name).read_bytes() for name in _ASSETS}

    @application.get("/")
    async def home(request: Request) -> HTMLResponse:
        headers = {**LOGIN_HEADERS, "Vary": "Cookie, Authorization"}
        # The dashboard belongs only to a browser session. Never substitute a bearer.
        sid = _single_session_cookie(request)
        if not sid or "authorization" in request.headers:
            return HTMLResponse(landing, headers=headers)

        runtime = request.app.state.runtime
        try:
            session = runtime.sessions.resolve(sid)
            claims = await authenticate_request(request, runtime=runtime)
            # Logout or absolute expiry can occur while waiting for the identity service.
            if runtime.sessions.resolve(sid) is not session:
                raise SessionError()
            if not extract_device_trusted(claims) or claims["exp"] != session.expires_at:
                raise InvalidToken()
            roles = extract_roles(claims)
        except AuthenticationFailure as failure:
            if failure.status == 503:
                request_id = new_request_id()
                headers.update({**RECOVERY_HEADERS, "X-Request-ID": request_id})
                return HTMLResponse(
                    render_auth_failure(503, "identity service unavailable", request_id,
                                        restoring=True),
                    status_code=503, headers=headers,
                )
            runtime.sessions.invalidate(sid)
            return HTMLResponse(landing, headers=headers)
        except InvalidToken:
            runtime.sessions.invalidate(sid)
            return HTMLResponse(landing, headers=headers)
        except SessionError:
            return HTMLResponse(landing, headers=headers)

        page = render_dashboard(
            session.csrf_token, username=claims["preferred_username"], roles=roles,
            device_trusted=True, expires_at=session.expires_at,
            logout_url=request.app.state.keycloak_logout_url, restored=True,
        )
        return HTMLResponse(page, headers={**DASHBOARD_HEADERS, "Vary": "Cookie, Authorization"})

    @application.get("/favicon.ico")
    async def favicon() -> Response:
        return Response(assets["ztx.svg"], headers=ASSET_HEADERS, media_type="image/svg+xml")

    @application.get("/static/{asset:path}")
    async def static_asset(asset: str) -> Response:
        if asset not in assets:
            return Response(status_code=404, headers=ASSET_HEADERS)
        return Response(assets[asset], headers=ASSET_HEADERS, media_type=_ASSETS[asset])
