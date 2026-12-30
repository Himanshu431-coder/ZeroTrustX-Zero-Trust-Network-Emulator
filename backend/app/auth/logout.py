"""Local BFF logout and the public Keycloak URL for browser navigation."""

import re
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response

from app.api.context import new_request_id

from .events import log_auth_event
from .login import CSRF_FAILED, SESSION_COOKIE
from .sessions import CSRFError, SessionError, SessionStore

_BAD_URL = re.compile(r"[\s\x00-\x1f\x7f\\?#]")
_REALM = re.compile(r"/realms/([A-Za-z0-9._-]+)/?")
_INVALID = "invalid logout configuration"


def build_logout_url(*, issuer: str, client_id: str) -> str:
    """Build the browser destination from trusted public configuration only."""
    if not isinstance(issuer, str) or _BAD_URL.search(issuer):
        raise ValueError(_INVALID)
    if not isinstance(client_id, str) or not client_id.strip():
        raise ValueError(_INVALID)
    try:
        parts = urlsplit(issuer)
        host, port = parts.hostname, parts.port
        query = urlencode({"client_id": client_id})
    except ValueError:
        raise ValueError(_INVALID) from None

    realm = _REALM.fullmatch(parts.path)
    if (
        parts.scheme not in ("http", "https") or not host
        or parts.username is not None or parts.netloc.endswith(":") or port == 0
        or not realm or realm[1] in (".", "..")
    ):
        raise ValueError(_INVALID)
    return issuer.rstrip("/") + "/protocol/openid-connect/logout?" + query


def _csrf_detail(values: list[str]) -> str:
    if len(values) > 1:
        return "csrf_invalid"
    return "csrf_mismatch" if values and values[0].strip() else "csrf_missing"


def create_logout_router(*, sessions: SessionStore, secure_cookies: bool) -> APIRouter:
    """Use the same session store as the login and protected routes."""
    router = APIRouter()

    @router.post("/auth/logout", status_code=204, response_class=Response)
    async def logout(request: Request) -> Response:
        request_id = new_request_id()
        headers = {"Cache-Control": "no-store", "X-Request-ID": request_id}
        values = request.headers.getlist("x-csrf-token")

        def error(status: int, message: str) -> HTMLResponse:
            return HTMLResponse(
                f"<!doctype html><title>ZeroTrustX</title><p>{message}</p>",
                status_code=status, headers=headers,
            )

        try:
            # The store checks session validity first, then CSRF, under one lock.
            sessions.logout(
                session_id=request.cookies.get(SESSION_COOKIE),
                csrf_token=values[0] if len(values) == 1 else None,
            )
        except SessionError:
            return error(401, "missing token")
        except CSRFError:
            log_auth_event(
                request_id=request_id, event="logout_csrf_failed",
                reason=CSRF_FAILED, detail=_csrf_detail(values),
            )
            return error(400, CSRF_FAILED)

        response = Response(status_code=204, headers=headers)
        response.delete_cookie(
            SESSION_COOKIE, path="/", secure=secure_cookies, httponly=True, samesite="strict",
        )
        return response

    return router
