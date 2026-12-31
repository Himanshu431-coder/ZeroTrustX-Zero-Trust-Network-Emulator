"""Tests for the PEP application factory and lifespan (PEP-1).

Real settings, registry parsing, stores and JWKS construction. Only the audit
pool is stubbed; no network, PostgreSQL, Keycloak, OPA or Docker is used.
"""

import asyncio
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
import traceback
from unittest.mock import Mock

import httpx
import pytest
from fastapi import FastAPI

from app.api import main
from app.auth import DeviceRegistry, DeviceRegistryError, LoginTransactionStore, SessionStore
from app.core import ConfigurationError

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1] / "backend"
REG_TOKEN = "synthetic-registration-token"
JWKS_URL = "http://keycloak:8080/realms/ztx/protocol/openid-connect/certs"

VALID_ENV = {
    "KEYCLOAK_ISSUER": "http://localhost:8080/realms/ztx",
    "KEYCLOAK_INTERNAL_URL": "http://keycloak:8080",
    "KEYCLOAK_REALM": "ztx",
    "PEP_CLIENT_ID": "ztx-pep",
    "PEP_CLIENT_SECRET": "synthetic-pep-secret",
    "LAB_DEVICE_CLIENT_ID": "ztx-lab-device",
    "LAB_DEVICE_CLIENT_SECRET": "synthetic-lab-secret",
    "WEB_CLIENT_ID": "ztx-web",
    "WEB_REDIRECT_URI": "http://127.0.0.1:8090/callback",
    "LAB_DEVICE_REGISTRY": json.dumps([{
        "device_id": "lab-host-01",
        "token_hash": hashlib.sha256(REG_TOKEN.encode()).hexdigest(),
        "status": "active",
        "registered_at": "2026-12-18T09:00:00Z",
    }]),
    "OPA_URL": "http://opa:8181",
    "OPA_DECISION_PATH": "/v1/data/ztx/authz/decision",
    "DATABASE_HOST": "postgres",
    "DATABASE_PORT": "5432",
    "DATABASE_NAME": "ztx",
    "PEP_DB_USER": "pep_writer",
    "PEP_DB_PASSWORD": "synthetic-db-password",
    "TZ": "Asia/Kolkata",
}
SECRET_VALUES = (
    "synthetic-pep-secret", "synthetic-lab-secret",
    "synthetic-db-password", REG_TOKEN, VALID_ENV["LAB_DEVICE_REGISTRY"],
    hashlib.sha256(REG_TOKEN.encode()).hexdigest(),
)


def run_lifespan(app, inside=None):
    """Enter and exit the lifespan, returning what inside(app) observed."""
    async def scenario():
        async with app.router.lifespan_context(app):
            return inside(app) if inside is not None else None

    return asyncio.run(scenario())


@pytest.fixture
def configured(monkeypatch):
    for name, value in VALID_ENV.items():
        monkeypatch.setenv(name, value)


@pytest.fixture
def pool(monkeypatch):
    calls = {"open": [], "close": 0}

    def fake_open(**kwargs):
        calls["open"].append(kwargs)

    def fake_close():
        calls["close"] += 1

    monkeypatch.setattr(main, "open_pool", fake_open)
    monkeypatch.setattr(main, "close_pool", fake_close)
    return calls


@pytest.fixture
def clients(monkeypatch):
    created = []
    real = httpx.AsyncClient

    def spy(**kwargs):
        client = real(**kwargs)
        created.append(client)
        return client

    monkeypatch.setattr(main.httpx, "AsyncClient", spy)
    return created


@pytest.fixture
def no_network(monkeypatch):
    async def forbidden(self, request):
        raise AssertionError("PEP-1 must not issue outbound requests")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)


def test_fresh_import_needs_no_configuration():
    env = {k: v for k, v in os.environ.items() if k not in VALID_ENV}
    env["PYTHONPATH"] = str(BACKEND_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    code = "import app.api.main as m; print(type(m.create_app()).__name__)"
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "FastAPI"


def test_construction_acquires_nothing(monkeypatch):
    for name in VALID_ENV:
        monkeypatch.delenv(name, raising=False)

    def forbidden(*args, **kwargs):
        raise AssertionError("no resource may be acquired during construction")

    monkeypatch.setattr(main, "load_settings", forbidden)
    monkeypatch.setattr(main, "open_pool", forbidden)
    monkeypatch.setattr(main, "build_jwks_client", forbidden)
    monkeypatch.setattr(main.httpx, "AsyncClient", forbidden)
    assert isinstance(main.create_app(), FastAPI)


def test_only_liveness_is_exposed(configured, pool, no_network):
    app = main.create_app()
    expected = [
        ("/healthz", {"GET"}),
        ("/{service}", None),
        ("/{service}/{path:path}", None),
    ]
    assert [(r.path, r.methods) for r in app.routes] == expected
    assert app.docs_url is None
    assert app.redoc_url is None
    assert app.openapi_url is None

    def running(application):
        assert [(r.path, r.methods) for r in application.routes] == [
            ("/healthz", {"GET"}),
            ("/auth/login", {"POST"}),
            ("/auth/callback", {"GET"}),
            ("/auth/logout", {"POST"}),
            *expected[1:],
        ]

    run_lifespan(app, running)
    assert [(r.path, r.methods) for r in app.routes] == expected


def test_runtime_is_absent_before_startup():
    app = main.create_app()
    assert app.state.runtime is None


def test_startup_exposes_every_runtime_resource(configured, pool, no_network):
    runtime = run_lifespan(main.create_app(), lambda app: app.state.runtime)
    assert isinstance(runtime, main.Runtime)
    assert runtime.settings.pep_client_id == "ztx-pep"
    assert isinstance(runtime.device_registry, DeviceRegistry)
    assert isinstance(runtime.login_transactions, LoginTransactionStore)
    assert isinstance(runtime.sessions, SessionStore)
    assert runtime.jwks_client is not None
    assert runtime.identity_http is not runtime.policy_http
    assert runtime.policy_http is not runtime.upstream_http


def test_settings_are_loaded_exactly_once(configured, pool, no_network, monkeypatch):
    load = Mock(wraps=main.load_settings)
    monkeypatch.setattr(main, "load_settings", load)
    run_lifespan(main.create_app())
    load.assert_called_once_with()


def test_jwks_factory_arguments_and_reuse(configured, pool, no_network, monkeypatch):
    built = []
    real = main.build_jwks_client

    def spy(url, **kwargs):
        client = real(url, **kwargs)
        built.append((url, kwargs, client))
        return client

    monkeypatch.setattr(main, "build_jwks_client", spy)
    runtime = run_lifespan(main.create_app(), lambda a: a.state.runtime)
    assert len(built) == 1
    url, kwargs, client = built[0]
    assert url == JWKS_URL
    assert kwargs == {
        "timeout_seconds": 2.0, "lifespan_seconds": 300, "cooldown_seconds": 30,
    }
    assert runtime.jwks_client is client


def test_audit_pool_arguments(configured, pool, no_network):
    run_lifespan(main.create_app())
    assert pool["open"] == [{
        "host": "postgres", "port": 5432, "dbname": "ztx",
        "user": "pep_writer", "password": "synthetic-db-password",
    }]


def test_client_configuration(configured, pool, no_network, monkeypatch):
    seen = []
    real = httpx.AsyncClient

    def spy(**kwargs):
        seen.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(main.httpx, "AsyncClient", spy)

    def inside(app):
        runtime = app.state.runtime
        for client in (runtime.identity_http, runtime.policy_http, runtime.upstream_http):
            assert client.timeout == httpx.Timeout(2.0)
            assert client.follow_redirects is False
            assert client.auth is None
            assert len(client.cookies) == 0
            assert not client.is_closed

    run_lifespan(main.create_app(), inside)
    assert len(seen) == 3
    for kwargs in seen:
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        assert kwargs["timeout"] == 2.0
        assert not {"auth", "headers"} & set(kwargs)


def test_response_cookies_are_never_retained(configured, pool, monkeypatch):
    async def respond(self, request):
        assert "cookie" not in request.headers
        return httpx.Response(200, headers={"set-cookie": "session=leaked; Path=/"})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", respond)

    async def scenario():
        app = main.create_app()
        async with app.router.lifespan_context(app):
            rt = app.state.runtime
            for client in (rt.identity_http, rt.policy_http, rt.upstream_http):
                for _ in range(2):
                    await client.post("https://service.test/check")
                    assert len(client.cookies) == 0

    asyncio.run(scenario())


def test_healthz_is_liveness_only(configured, pool, no_network):
    async def scenario():
        app = main.create_app()
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://pep") as client:
                response = await client.get("/healthz")
                assert response.status_code == 200
                assert "set-cookie" not in response.headers

    asyncio.run(scenario())


def test_stores_are_usable_during_lifespan(configured, pool, no_network):
    def inside(app):
        runtime = app.state.runtime
        start = runtime.login_transactions.start()
        transaction = runtime.login_transactions.consume(
            correlation_cookie=start.correlation_cookie, state=start.state
        )
        assert transaction.state == start.state
        session = runtime.sessions.create(
            access_token="synthetic-access-token",
            expires_at=time.time() + 300,
        )
        assert runtime.sessions.resolve(session.session_id).csrf_token == session.csrf_token

    run_lifespan(main.create_app(), inside)


def test_shutdown_releases_resources_once(configured, pool, no_network):
    app = main.create_app()
    runtime = run_lifespan(app, lambda a: a.state.runtime)
    assert runtime.identity_http.is_closed
    assert runtime.policy_http.is_closed
    assert runtime.upstream_http.is_closed
    assert pool["close"] == 1
    assert app.state.runtime is None


def test_repeated_lifespans_are_clean(configured, pool, no_network):
    app = main.create_app()
    for _ in range(2):
        run_lifespan(app)
    assert len(pool["open"]) == 2
    assert pool["close"] == 2


def test_application_instances_are_independent(configured, pool, no_network):
    first, second = main.create_app(), main.create_app()

    async def scenario():
        async with first.router.lifespan_context(first):
            async with second.router.lifespan_context(second):
                a, b = first.state.runtime, second.state.runtime
                assert a.sessions is not b.sessions
                assert a.login_transactions is not b.login_transactions
                assert a.identity_http is not b.identity_http
                assert a.device_registry is not b.device_registry

    asyncio.run(scenario())


def test_configuration_failure_prevents_startup(configured, pool, no_network, monkeypatch):
    monkeypatch.delenv("PEP_CLIENT_SECRET")
    with pytest.raises(ConfigurationError):
        run_lifespan(main.create_app())
    assert pool["open"] == []
    assert pool["close"] == 0


def test_registry_failure_prevents_startup(configured, pool, no_network, monkeypatch):
    monkeypatch.setenv("LAB_DEVICE_REGISTRY", "{not json")
    with pytest.raises(DeviceRegistryError):
        run_lifespan(main.create_app())
    assert pool["open"] == []


@pytest.mark.parametrize("target", ["parse_device_registry", "build_jwks_client"])
def test_early_failure_creates_no_clients(configured, pool, no_network, clients, monkeypatch, target):
    def boom(*args, **kwargs):
        raise RuntimeError("factory failed")

    monkeypatch.setattr(main, target, boom)
    with pytest.raises(RuntimeError):
        run_lifespan(main.create_app())
    assert clients == []
    assert pool["close"] == 0


def test_client_creation_failure_closes_earlier_clients(configured, pool, no_network, monkeypatch):
    created = []
    real = httpx.AsyncClient

    def flaky(**kwargs):
        if created:
            raise RuntimeError("client creation failed")
        client = real(**kwargs)
        created.append(client)
        return client

    monkeypatch.setattr(main.httpx, "AsyncClient", flaky)
    with pytest.raises(RuntimeError):
        run_lifespan(main.create_app())
    assert len(created) == 1
    assert created[0].is_closed
    assert pool["close"] == 0


def check_failed_pool(message, clients, monkeypatch):
    close = Mock()
    monkeypatch.setattr(main, "open_pool", Mock(side_effect=RuntimeError(message)))
    monkeypatch.setattr(main, "close_pool", close)
    with pytest.raises(RuntimeError, match=message):
        run_lifespan(main.create_app())
    assert len(clients) == 3 and all(client.is_closed for client in clients)
    close.assert_not_called()


def test_pool_failure_closes_clients(configured, no_network, clients, monkeypatch):
    check_failed_pool("audit pool could not be opened", clients, monkeypatch)


def test_duplicate_pool_does_not_close_a_foreign_pool(configured, no_network, clients, monkeypatch):
    check_failed_pool("audit pool is already open", clients, monkeypatch)


def test_body_exception_still_releases_resources(configured, pool, no_network, clients):
    def boom(app):
        raise ValueError("handler failure")

    with pytest.raises(ValueError):
        run_lifespan(main.create_app(), boom)
    assert all(client.is_closed for client in clients)
    assert pool["close"] == 1


def test_cleanup_continues_when_one_cleanup_fails(configured, no_network, clients, monkeypatch):
    monkeypatch.setattr(main, "open_pool", lambda **kwargs: None)

    def broken_close():
        raise RuntimeError("close failed")

    monkeypatch.setattr(main, "close_pool", broken_close)
    with pytest.raises(RuntimeError):
        run_lifespan(main.create_app())
    assert all(client.is_closed for client in clients)


def test_original_failure_is_not_suppressed(configured, pool, clients, monkeypatch):
    def reject(**kwargs):
        raise ValueError("startup failure")

    def broken_close():
        raise RuntimeError("cleanup failure")

    monkeypatch.setattr(main, "Runtime", reject)
    monkeypatch.setattr(main, "close_pool", broken_close)
    with pytest.raises(ValueError, match="startup failure") as error:
        run_lifespan(main.create_app())
    assert "PEP resource cleanup also failed." in error.value.__notes__
    assert all(client.is_closed for client in clients)


def test_cancellation_during_pool_open(configured, pool, clients, monkeypatch):
    async def scenario():
        started, finish = asyncio.Event(), asyncio.Event()

        async def worker(func, **kwargs):
            if func is main.open_pool:
                started.set()
                await finish.wait()
            return func(**kwargs)

        monkeypatch.setattr(main, "run_in_threadpool", worker)
        app = main.create_app()
        task = asyncio.create_task(app.router.lifespan_context(app).__aenter__())
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert app.state.runtime is None

    asyncio.run(scenario())
    assert pool["close"] == 1
    assert all(client.is_closed for client in clients)


def test_startup_errors_hide_secrets(configured, pool, no_network, monkeypatch):
    monkeypatch.delenv("PEP_DB_PASSWORD")
    with pytest.raises(ConfigurationError) as excinfo:
        run_lifespan(main.create_app())
    exc = excinfo.value
    rendered = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    for secret in SECRET_VALUES:
        assert secret not in rendered


def test_no_output_during_construction_or_lifespan(configured, pool, no_network, capsys):
    run_lifespan(main.create_app())
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_runtime_repr_hides_secrets(configured, pool, no_network):
    runtime = run_lifespan(main.create_app(), lambda app: app.state.runtime)
    rendered = repr(runtime)
    for secret in SECRET_VALUES:
        assert secret not in rendered
