"""Bind browser authentication routes to the current application lifespan."""

import html
from functools import partial
from contextlib import contextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI

from app.auth import build_logout_url, create_login_router, create_logout_router

# Contract-fixed Phase 1 values (Sections 8.2, 8.4, 16). Never request-derived.
EXPECTED_ORIGIN = "http://localhost:8000"
BFF_CALLBACK_URI = EXPECTED_ORIGIN + "/auth/callback"
SECURE_COOKIES = urlsplit(EXPECTED_ORIGIN).scheme == "https"


def public_authorization_url(issuer: str) -> str:
    """Browser-facing endpoint from the public issuer, not the internal base."""
    return issuer.rstrip("/") + "/protocol/openid-connect/auth"


def keycloak_logout_url(settings) -> str:
    """Public end-session URL for the frontend to navigate to after local logout."""
    return build_logout_url(
        issuer=settings.keycloak_issuer, client_id=settings.lab_device_client_id
    )


def render_login_page(csrf_token: str) -> str:
    """Minimal response for API-only deployments."""
    token = html.escape(csrf_token, quote=True)
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>ZeroTrustX</title>"
        f'<meta name="ztx-csrf-token" content="{token}">'
        "</head><body><p>Signed in.</p></body></html>"
    )


@contextmanager
def mounted_auth_routes(application: FastAPI, runtime):
    """Register /auth/login, /auth/callback and /auth/logout for this lifespan."""
    settings = runtime.settings
    authorization_url = public_authorization_url(settings.keycloak_issuer)
    logout_url = keycloak_logout_url(settings)

    dashboard = None
    failure_page = None
    if getattr(application.state, "web_enabled", False):
        from app.web import render_dashboard
        from app.web.recovery import render_auth_failure

        failure_page = render_auth_failure

        dashboard = partial(render_dashboard, logout_url=logout_url)

    login_router = create_login_router(
        http=runtime.identity_http,
        jwks_client=runtime.jwks_client,
        device_registry=runtime.device_registry,
        transactions=runtime.login_transactions,
        sessions=runtime.sessions,
        expected_origin=EXPECTED_ORIGIN,
        authorization_url=authorization_url,
        token_url=settings.token_url,
        issuer=settings.keycloak_issuer,
        callback_uri=BFF_CALLBACK_URI,
        lab_device_client_id=settings.lab_device_client_id,
        lab_device_client_secret=settings.lab_device_client_secret,
        pep_client_id=settings.pep_client_id,
        secure_cookies=SECURE_COOKIES,
        render_ui=render_login_page,
        render_signed_in=dashboard,
        render_failure=failure_page,
    )
    logout_router = create_logout_router(
        sessions=runtime.sessions, secure_cookies=SECURE_COOKIES
    )

    # Both factories supply endpoints only. Repeated include_router() calls
    # would also keep nesting FastAPI lifespan handlers across restarts.
    routes = application.routes
    added = login_router.routes + logout_router.routes
    index = next((i for i, route in enumerate(routes) if "{" in route.path), len(routes))
    routes[index:index] = added
    try:
        application.state.keycloak_logout_url = logout_url
        yield
    finally:
        application.state.keycloak_logout_url = None
        mounted = {id(route) for route in added}
        routes[:] = [route for route in routes if id(route) not in mounted]
