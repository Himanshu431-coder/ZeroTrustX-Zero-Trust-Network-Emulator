"""Trusted login initiation and callback orchestration (Contracts v0.4.3 8.1-8.3).

Routes only. Device registration, transactions, sessions, OIDC exchange and both
JWT verifiers are reused unchanged; every dependency is injected.
"""

import re
from collections.abc import Callable
from urllib.parse import parse_qs, urlencode

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response
from starlette.concurrency import run_in_threadpool

from app.api.context import new_request_id
from app.browser_headers import DASHBOARD_HEADERS, RECOVERY_HEADERS
from app.security.errors import IdentityUnavailable, InvalidToken, TokenExpired
from app.security.tokens import extract_device_trusted, extract_roles, verify_access_token

from .devices import DeviceRegistry, is_registered_device
from .events import log_auth_event
from .oidc import OIDCError, exchange_authorization_code, verify_id_token
from .pkce import PKCE_METHOD
from .sessions import SessionError, SessionStore
from .transactions import (
    LOGIN_TRANSACTION_TTL_SECONDS,
    LoginTransactionError,
    LoginTransactionStore,
)

LOGIN_COOKIE = "ztx_login"
SESSION_COOKIE = "ztx_session"
OUTBOUND_TIMEOUT_SECONDS = 2.0
CLOCK_LEEWAY_SECONDS = 30

CSRF_FAILED = "csrf validation failed"
NOT_REGISTERED = "device not registered"
TRANSACTION_INVALID = "login transaction invalid"
IDENTITY_DOWN = "identity service unavailable"


def create_login_router(
    *,
    http: httpx.AsyncClient,
    jwks_client,
    device_registry: DeviceRegistry,
    transactions: LoginTransactionStore,
    sessions: SessionStore,
    expected_origin: str,
    authorization_url: str,
    token_url: str,
    issuer: str,
    callback_uri: str,
    lab_device_client_id: str,
    lab_device_client_secret: str,
    pep_client_id: str,
    secure_cookies: bool,
    render_ui: Callable[[str], str],
    render_signed_in: Callable[..., str] | None = None,
    render_failure: Callable[[int, str, str], str] | None = None,
) -> APIRouter:
    """Build the /auth/login and /auth/callback router from injected dependencies."""
    router = APIRouter()

    def _reject(
        request_id: str,
        status: int,
        reason: str,
        event: str,
        detail: str,
        username: str | None = None,
    ) -> HTMLResponse:
        log_auth_event(
            request_id=request_id, event=event, reason=reason, detail=detail,
            username=username,
        )
        page = f"<!doctype html><title>ZeroTrustX</title><p>{reason}</p>"
        headers = {"Cache-Control": "no-store", "X-Request-ID": request_id}
        if render_failure is not None:
            headers.update(RECOVERY_HEADERS)
            try:
                rendered = render_failure(status, reason, request_id)
                if isinstance(rendered, str) and rendered.strip():
                    page = rendered
            except Exception:
                # A rendering failure must not prevent callback cookie cleanup.
                pass
        response = HTMLResponse(page, status_code=status, headers=headers)
        if event == "callback_rejected":
            _clear_login_cookie(response)
        return response

    def _clear_login_cookie(response: Response) -> None:
        response.delete_cookie(
            LOGIN_COOKIE, path="/auth", secure=secure_cookies,
            httponly=True, samesite="lax",
        )

    @router.post("/auth/login")
    async def login(request: Request) -> Response:
        request_id = new_request_id()

        # Origin is checked before the body is read or parsed.
        origins = request.headers.getlist("origin")
        if len(origins) != 1 or origins[0] != expected_origin:
            return _reject(
                request_id, 400, CSRF_FAILED, "login_csrf_failed", "origin_mismatch",
            )

        def refuse(detail: str) -> HTMLResponse:
            return _reject(request_id, 403, NOT_REGISTERED, "login_refused", detail)

        content_types = request.headers.getlist("content-type")
        if len(content_types) != 1 or (
            content_types[0].partition(";")[0].strip().lower() != "application/x-www-form-urlencoded"
        ):
            return refuse("unsupported_content_type")

        try:
            body = (await request.body()).decode("utf-8")
            if re.search(r"%(?![0-9A-Fa-f]{2})", body):
                raise ValueError("invalid form encoding")
            fields = parse_qs(body, keep_blank_values=True, strict_parsing=True, errors="strict")
        except ValueError:
            return refuse("malformed_form")

        if set(fields) != {"device_id", "registration_token"} or any(
            len(values) != 1 or not values[0].strip() for values in fields.values()
        ):
            return refuse("invalid_registration_fields")

        if not is_registered_device(
            device_registry,
            device_id=fields["device_id"][0],
            registration_token=fields["registration_token"][0],
        ):
            return refuse("device_not_registered")

        start = transactions.start(previous_cookie=request.cookies.get(LOGIN_COOKIE))
        location = authorization_url + "?" + urlencode({
            "client_id": lab_device_client_id,
            "response_type": "code",
            "scope": "openid profile",
            "redirect_uri": callback_uri,
            "state": start.state,
            "nonce": start.nonce,
            "code_challenge": start.code_challenge,
            "code_challenge_method": PKCE_METHOD,
        })
        response = Response(
            status_code=303,
            headers={
                "Location": location,
                "Cache-Control": "no-store",
                "X-Request-ID": request_id,
            },
        )
        response.set_cookie(
            LOGIN_COOKIE, start.correlation_cookie,
            max_age=LOGIN_TRANSACTION_TTL_SECONDS, path="/auth",
            secure=secure_cookies, httponly=True, samesite="lax",
        )
        return response

    @router.get("/auth/callback")
    async def callback(request: Request) -> Response:
        request_id = new_request_id()

        def reject(status: int, reason: str, detail: str, username: str | None = None):
            return _reject(
                request_id, status, reason, "callback_rejected", detail,
                username=username,
            )

        username = None
        try:
            # Consume by cookie hash before inspecting code or provider errors.
            states = request.query_params.getlist("state")
            transaction = transactions.consume(
                correlation_cookie=request.cookies.get(LOGIN_COOKIE),
                state=states[0] if len(states) == 1 else None,
            )
            codes = request.query_params.getlist("code")
            if request.query_params.getlist("error") or len(codes) != 1 or not codes[0].strip():
                return reject(400, TRANSACTION_INVALID, "callback_parameters_invalid")

            pair = await exchange_authorization_code(
                http, token_url=token_url, client_id=lab_device_client_id,
                client_secret=lab_device_client_secret, code=codes[0],
                redirect_uri=callback_uri, code_verifier=transaction.code_verifier,
                timeout_seconds=OUTBOUND_TIMEOUT_SECONDS, confidential=True,
            )
            id_claims = await run_in_threadpool(
                verify_id_token, pair.id_token, jwks_client=jwks_client,
                issuer=issuer, client_id=lab_device_client_id,
                expected_nonce=transaction.nonce, leeway_seconds=CLOCK_LEEWAY_SECONDS,
            )
            access_claims = await run_in_threadpool(
                verify_access_token, pair.access_token, jwks_client=jwks_client,
                issuer=issuer, audience=pep_client_id, leeway_seconds=CLOCK_LEEWAY_SECONDS,
            )

            # Proposed callback safeguards, pending contract clarification.
            if id_claims["sub"] != access_claims["sub"]:
                return reject(400, TRANSACTION_INVALID, "subject_mismatch")
            username = access_claims.get("preferred_username")
            trusted = extract_device_trusted(access_claims)
            if not trusted:
                return reject(400, TRANSACTION_INVALID, "device_not_trusted", username)
            if render_signed_in is not None:
                roles = extract_roles(access_claims)
            session = sessions.create(
                access_token=pair.access_token, expires_at=access_claims["exp"]
            )
        except (LoginTransactionError, OIDCError) as exc:
            return reject(400, TRANSACTION_INVALID, exc.detail)
        except IdentityUnavailable:
            return reject(503, IDENTITY_DOWN, "identity_service_unavailable")
        except (InvalidToken, TokenExpired):
            return reject(400, TRANSACTION_INVALID, "access_token_invalid")
        except SessionError:
            return reject(400, TRANSACTION_INVALID, "session_lifetime_invalid", username)
        except Exception:
            return reject(500, TRANSACTION_INVALID, "internal_error")

        try:
            if render_signed_in is None:
                html = render_ui(session.csrf_token)
            else:
                html = render_signed_in(
                    session.csrf_token,
                    username=username,
                    roles=roles,
                    device_trusted=trusted,
                    expires_at=access_claims["exp"],
                )
            if not isinstance(html, str) or not html.strip():
                raise ValueError("empty login page")
            response = HTMLResponse(
                html,
                headers={"Cache-Control": "no-store", "X-Request-ID": request_id},
            )
            if render_signed_in is not None:
                response.headers.update(DASHBOARD_HEADERS)
            _clear_login_cookie(response)
            response.set_cookie(
                SESSION_COOKIE, session.session_id, max_age=session.max_age, path="/",
                secure=secure_cookies, httponly=True, samesite="strict",
            )
        except Exception:
            sessions.invalidate(session.session_id)
            return reject(500, TRANSACTION_INVALID, "internal_error", username)
        return response

    return router
