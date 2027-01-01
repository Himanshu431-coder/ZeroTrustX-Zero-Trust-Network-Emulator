"""FastAPI factory and per-lifespan resources for the ZeroTrustX PEP."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any

import httpx
from fastapi import FastAPI, Response
from starlette.concurrency import run_in_threadpool

from app.api.auth_routes import mounted_auth_routes
from app.api.protected import register_protected_routes
from app.audit import close_pool, open_pool
from app.auth import (
    DeviceRegistry,
    LoginTransactionStore,
    SessionStore,
    parse_device_registry,
)
from app.core import Settings, load_settings
from app.security.tokens import build_jwks_client

OUTBOUND_TIMEOUT_SECONDS = 2.0
JWKS_LIFESPAN_SECONDS = 300
JWKS_COOLDOWN_SECONDS = 30


@dataclass(frozen=True, repr=False)
class Runtime:
    """Shared clients, settings and in-memory authentication stores."""

    settings: Settings
    # The public factory returns a private client type; it is held opaquely.
    jwks_client: Any
    identity_http: httpx.AsyncClient
    policy_http: httpx.AsyncClient
    upstream_http: httpx.AsyncClient
    device_registry: DeviceRegistry
    login_transactions: LoginTransactionStore
    sessions: SessionStore


class _RejectCookies(DefaultCookiePolicy):
    """Keep service responses from setting cookies for later requests."""

    def set_ok(self, cookie, request):
        return False


def _build_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        cookies=CookieJar(policy=_RejectCookies()),
        timeout=OUTBOUND_TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=False,
    )


async def _acquire_pool(settings: Settings, stack: AsyncExitStack) -> None:
    await run_in_threadpool(
        open_pool,
        host=settings.database_host,
        port=settings.database_port,
        dbname=settings.database_name,
        user=settings.pep_db_user,
        password=settings.pep_db_password,
    )
    stack.push_async_callback(run_in_threadpool, close_pool)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Acquire shared resources once, then release them in reverse order."""
    stack = AsyncExitStack()
    failure = None
    try:
        settings = load_settings()
        device_registry = parse_device_registry(settings.lab_device_registry)
        transactions, sessions = LoginTransactionStore(), SessionStore()
        jwks_client = build_jwks_client(
            settings.jwks_url,
            timeout_seconds=OUTBOUND_TIMEOUT_SECONDS,
            lifespan_seconds=JWKS_LIFESPAN_SECONDS,
            cooldown_seconds=JWKS_COOLDOWN_SECONDS,
        )

        identity_http = await stack.enter_async_context(_build_client())
        policy_http = await stack.enter_async_context(_build_client())
        upstream_http = await stack.enter_async_context(_build_client())

        # A worker thread can finish opening the pool after startup is cancelled.
        opening = asyncio.create_task(_acquire_pool(settings, stack))
        try:
            await asyncio.shield(opening)
        except asyncio.CancelledError:
            await asyncio.gather(opening, return_exceptions=True)
            raise

        runtime = Runtime(
            settings=settings,
            jwks_client=jwks_client,
            identity_http=identity_http,
            policy_http=policy_http,
            upstream_http=upstream_http,
            device_registry=device_registry,
            login_transactions=transactions,
            sessions=sessions,
        )
        stack.enter_context(mounted_auth_routes(app, runtime))
        app.state.runtime = runtime
        try:
            yield
        finally:
            app.state.runtime = None
    except BaseException as exc:
        failure = exc
        raise
    finally:
        try:
            await stack.aclose()
        except Exception:
            if failure is None:
                raise
            failure.add_note("PEP resource cleanup also failed.")


def create_app(*, web_enabled: bool = False) -> FastAPI:
    """Build the API, optionally including the browser UI."""
    application = FastAPI(
        title="ZeroTrustX PEP",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    application.state.runtime = None
    application.state.keycloak_logout_url = None

    @application.get("/healthz")
    async def healthz() -> Response:
        return Response(status_code=200)

    application.state.web_enabled = web_enabled
    if web_enabled:
        from app.api.web_routes import register_web_routes

        register_web_routes(application)
    register_protected_routes(application)
    return application


app = create_app(web_enabled=True)
