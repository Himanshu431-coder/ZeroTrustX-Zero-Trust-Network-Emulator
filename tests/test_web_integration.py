"""Browser-enabled FastAPI integration using the PEP-2 mock identity provider."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import Response

from app.api import main, protected
from app.auth import SessionError
import app.web as web

if __package__:
    from . import test_api_auth_routes as auth
else:
    import test_api_auth_routes as auth

# Reuse the existing synthetic realm, signed JWTs, mocked JWKS and database pool.
app_env = auth.app_env
signing_key = auth.signing_key
anyio_backend = auth.anyio_backend
pytestmark = pytest.mark.anyio


@pytest.fixture
def site(app_env):
    app_env.app = main.create_app(web_enabled=True)
    return app_env


@pytest.fixture
async def browser(site):
    async with auth.running(site.app) as client:
        yield client


async def callback(site, browser):
    start, state, code = await auth.login(browser, site.keycloak)
    assert start.status_code == 303
    return await browser.get("/auth/callback", params={"state": state, "code": code})


async def test_server_entry_and_api_only_factory():
    paths = [route.path for route in main.app.routes]
    assert paths.index("/") < paths.index("/{service}")
    assert paths.index("/static/{asset:path}") < paths.index("/{service}/{path:path}")
    assert "/" not in [route.path for route in main.create_app().routes]


async def test_landing_page(site, browser):
    response = await browser.get("/")
    assert response.status_code == 200
    assert response.text == web.render_device_login_page()
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert not response.cookies and not site.keycloak.requests


@pytest.mark.parametrize("path,mime", [
    ("/static/styles.css", "text/css"), ("/static/login.js", "text/javascript"),
    ("/static/dashboard.css", "text/css"), ("/static/dashboard.js", "text/javascript"),
    ("/static/ztx.svg", "image/svg+xml"), ("/favicon.ico", "image/svg+xml"),
])
async def test_assets(browser, path, mime):
    response = await browser.get(path)
    assert response.status_code == 200 and response.content
    assert response.headers["content-type"].startswith(mime)
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("name", ["missing.js", "dashboard.html", "pages.py", "nested/styles.css"])
async def test_unlisted_assets_are_private(browser, name):
    response = await browser.get("/static/" + name)
    assert response.status_code == 404 and not response.content


async def test_callback_details_and_logout(site, browser):
    response = await callback(site, browser)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "origin"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    page = response.text
    sid = browser.cookies[auth.SESSION_COOKIE]
    session = site.app.state.runtime.sessions.resolve(sid)
    assert auth.CSRF_META.findall(page) == [session.csrf_token]
    assert page.count(session.csrf_token) == 1
    assert f'data-expiry="{session.expires_at}"' in page
    assert f'data-url="{auth.LOGOUT_URL}"' in page
    for expected in ("alice", "service_a_user", "Trusted", "/static/dashboard.js"):
        assert expected in page
    for value in (sid, auth.REG_TOKEN, auth.LAB_SECRET, *site.keycloak.issued.values(),
                  "Simulation · Sample data", "preview-only"):
        assert value not in page
    assert (await browser.post("/auth/logout")).status_code == 400
    result = await browser.post("/auth/logout", headers={"X-CSRF-Token": session.csrf_token})
    assert result.status_code == 204
    with pytest.raises(SessionError):
        site.app.state.runtime.sessions.resolve(sid)


async def test_escaped_verified_fields(site, browser):
    site.keycloak.access_overrides.update(
        preferred_username="<strong>test</strong>", realm_access={"roles": ["<em>role</em>"]}
    )
    page = (await callback(site, browser)).text
    assert "&lt;strong&gt;test&lt;/strong&gt;" in page
    assert "&lt;em&gt;role&lt;/em&gt;" in page
    assert "<strong>test</strong>" not in page


async def test_invalid_role_shape_rejects_login(site, browser):
    site.keycloak.access_overrides["realm_access"] = {"roles": "admin"}
    response = await callback(site, browser)
    assert response.status_code == 400
    assert auth.SESSION_COOKIE not in browser.cookies


async def test_untrusted_device_never_sees_dashboard(site, browser):
    site.keycloak.access_overrides["device_trusted"] = False
    response = await callback(site, browser)
    assert response.status_code == 400
    assert "ztx-csrf-token" not in response.text
    assert auth.SESSION_COOKIE not in browser.cookies


async def test_missing_correlation_never_renders_dashboard(browser):
    response = await browser.get("/auth/callback?state=bad&code=bad")
    assert response.status_code == 400
    assert "ztx-csrf-token" not in response.text


@pytest.mark.parametrize("method,path", [("GET", "/a/records"), ("POST", "/b/items")])
async def test_protected_routes_still_enforce(browser, monkeypatch, method, path):
    enforce = AsyncMock(return_value=SimpleNamespace(response=Response(status_code=403)))
    monkeypatch.setattr(protected, "enforce_request", enforce)
    assert (await browser.get("/")).status_code == 200
    assert (await browser.get("/static/dashboard.js")).status_code == 200
    enforce.assert_not_awaited()
    assert (await browser.request(method, path)).status_code == 403
    enforce.assert_awaited_once()
    assert enforce.await_args.kwargs["service"] == path[1]


async def test_web_routes_survive_repeated_lifespans(site):
    original = list(site.app.routes)
    for _ in range(2):
        async with auth.running(site.app) as browser:
            assert (await browser.get("/")).status_code == 200
            assert (await callback(site, browser)).status_code == 200
        assert site.app.routes == original


async def test_render_failure_invalidates_session(site, monkeypatch):
    def broken(*args, **kwargs):
        raise ValueError("synthetic failure")

    monkeypatch.setattr(web, "render_dashboard", broken)
    async with auth.running(site.app) as browser:
        store = site.app.state.runtime.sessions
        captured = []
        create = store.create

        def capture(**kwargs):
            session = create(**kwargs)
            captured.append(session.session_id)
            return session

        monkeypatch.setattr(store, "create", capture)
        response = await callback(site, browser)
        assert response.status_code == 500
        assert "synthetic failure" not in response.text
        assert auth.SESSION_COOKIE not in browser.cookies
        assert len(captured) == 1
        with pytest.raises(SessionError):
            store.resolve(captured[0])
