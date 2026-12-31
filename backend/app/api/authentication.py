"""Authenticate a protected request before mapping, policy and terminal audit."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from fastapi import Request
from starlette.concurrency import run_in_threadpool

from app.auth.login import SESSION_COOKIE
from app.auth.sessions import CSRFError, SessionError, requires_csrf, validate_csrf
from app.security.credentials import SESSION, select_credential
from app.security.errors import MissingCredential, SecurityError
from app.security.introspection import check_active
from app.security.tokens import verify_access_token

if TYPE_CHECKING:
    from app.api.main import Runtime

OUTBOUND_TIMEOUT_SECONDS = 2.0
CLOCK_LEEWAY_SECONDS = 30
CSRF_HEADER = "x-csrf-token"


@dataclass(frozen=True, repr=False)
class _FailureFields:
    status: int
    stage: str
    reason: str
    username: str | None = None


class AuthenticationFailure(_FailureFields, Exception):
    """Freeze audit fields while allowing Python to attach traceback information."""

    def __init__(self, status: int, stage: str, reason: str, username: str | None = None):
        super().__init__(status, stage, reason, username)
        Exception.__init__(self, f"{stage}: {reason}")


def _single_session_cookie(request: Request) -> str | None:
    """Inspect all headers before duplicate cookie names collapse into a dict."""
    found = None
    for header in request.headers.getlist("cookie"):
        for part in header.split(";"):
            name, separator, value = part.partition("=")
            if separator and name.strip() == SESSION_COOKIE:
                if found is not None:
                    return None
                found = value
    return found


def _access_token(request: Request, runtime: "Runtime") -> str:
    authorization = request.headers.getlist("authorization")
    cookie = None if authorization else _single_session_cookie(request)
    choice = select_credential(authorization, cookie)
    if choice.mechanism != SESSION:
        return choice.value

    try:
        session = runtime.sessions.resolve(choice.value)
    except SessionError:
        raise MissingCredential() from None

    if requires_csrf(request.method):
        values = request.headers.getlist(CSRF_HEADER)
        try:
            validate_csrf(session, values[0] if len(values) == 1 else None)
        except CSRFError:
            raise AuthenticationFailure(400, "token", "csrf validation failed") from None
    return session.access_token


async def authenticate_request(request: Request, *, runtime: "Runtime") -> dict:
    """Return verified claims only after Keycloak confirms an active session."""
    settings = runtime.settings
    username = None
    try:
        token = _access_token(request, runtime)
        claims = await run_in_threadpool(
            verify_access_token,
            token,
            jwks_client=runtime.jwks_client,
            issuer=settings.keycloak_issuer,
            audience=settings.pep_client_id,
            leeway_seconds=CLOCK_LEEWAY_SECONDS,
        )
        username = claims["preferred_username"]
        await check_active(
            runtime.identity_http,
            introspection_url=settings.introspection_url,
            client_id=settings.pep_client_id,
            client_secret=settings.pep_client_secret,
            token=token,
            timeout_seconds=OUTBOUND_TIMEOUT_SECONDS,
        )
    except SecurityError as exc:
        raise AuthenticationFailure(exc.status, exc.stage, exc.reason, username) from None
    return claims
