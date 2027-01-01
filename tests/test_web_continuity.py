"""Session continuity across real FastAPI requests with a simulated identity provider."""

from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest

from app.api import main, authentication
from app.auth import SessionError
from app.security.errors import InvalidToken
from app.web import render_device_login_page

if __package__:
    from . import test_api_auth_routes as auth
else:
    import test_api_auth_routes as auth

app_env = auth.app_env
signing_key = auth.signing_key
anyio_backend = auth.anyio_backend
pytestmark = pytest.mark.anyio


@pytest.fixture
async def site(app_env, monkeypatch):
    app = main.create_app(web_enabled=True)
    provider = app_env.keycloak
    lab = SimpleNamespace(provider=provider, checks=[], active=True, during=None)

    async def handle(transport, request):
        if str(request.url) == auth.TOKEN_URL:
            return await provider.handle(request)
        assert str(request.url) == auth.TOKEN_URL + "/introspect"
        assert request.method == "POST"
        assert parse_qs((await request.aread()).decode()) == {"token": [provider.issued["access_token"]]}
        lab.checks.append(request.method)
        if lab.during:
            lab.during()
        if isinstance(lab.active, Exception):
            raise lab.active
        return httpx.Response(200, json={"active": lab.active})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    async with auth.running(app) as client:
        lab.client = client
        lab.store = app.state.runtime.sessions
        yield lab


async def sign_in(site):
    site.sid = await auth.sign_in(site.client, site.provider)
    site.session = site.store.resolve(site.sid)


def landing(response):
    assert response.status_code == 200
    assert response.text == render_device_login_page()
    assert "ztx-csrf-token" not in response.text
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("headers", [
    {}, {"Cookie": "ztx_session=missing"}, {"Authorization": "Bearer demo"},
    {"Cookie": "ztx_session="},
])
async def test_public_entry(site, headers):
    landing(await site.client.get("/", headers=headers))
    assert not site.checks and not site.provider.requests


async def test_two_reloads_preserve_session(site):
    await sign_in(site)
    for delay in (60, 239):
        site.provider.now += delay
        response = await site.client.get("/")
        assert response.status_code == 200
        assert "Session restored" in response.text
        assert "alice" in response.text and "service_a_user" in response.text
        assert auth.CSRF_META.search(response.text).group(1) == site.session.csrf_token
        assert f'data-expiry="{site.session.expires_at}"' in response.text
        assert site.store.resolve(site.sid) is site.session
        assert "set-cookie" not in response.headers
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-frame-options"] == "DENY"
        for secret in (site.sid, auth.REG_TOKEN, *site.provider.issued.values()):
            assert secret not in response.text
    assert len(site.checks) == 2
    assert len(site.provider.requests) == 1
    site.provider.now += 1
    landing(await site.client.get("/"))
    assert len(site.checks) == 2


@pytest.mark.parametrize("kind", ["mixed", "duplicate", "separate"])
async def test_ambiguous_credentials_show_no_dashboard(site, kind):
    await sign_in(site)
    cookie = f"ztx_session={site.sid}"
    headers = {
        "mixed": [("Authorization", "Bearer other")],
        "duplicate": [("Cookie", f"{cookie}; {cookie}")],
        "separate": [("Cookie", cookie), ("Cookie", cookie)],
    }
    landing(await site.client.get("/", headers=headers[kind]))
    assert not site.checks
    assert site.store.resolve(site.sid) is site.session


async def test_revocation_stops_restoration(site):
    await sign_in(site)
    site.active = False
    landing(await site.client.get("/"))
    with pytest.raises(SessionError):
        site.store.resolve(site.sid)
    landing(await site.client.get("/"))
    assert len(site.checks) == 1


@pytest.mark.parametrize("outcome", [httpx.ConnectError("private-error"), "true", 1, None])
async def test_unavailable_fails_closed_without_extending_session(site, outcome):
    await sign_in(site)
    site.active = outcome
    response = await site.client.get("/")
    assert response.status_code == 503
    assert "Check session again" in response.text
    assert response.headers["x-request-id"] in response.text
    assert response.headers["cache-control"] == "no-store"
    for secret in ("alice", "private-error", site.session.csrf_token, site.session.access_token):
        assert secret not in response.text
    assert "set-cookie" not in response.headers
    assert site.store.resolve(site.sid) is site.session
    site.active = True
    assert "Session restored" in (await site.client.get("/")).text
    assert len(site.checks) == 2


@pytest.mark.parametrize("event", ["logout", "expiry"])
async def test_session_ends_during_check(site, event):
    await sign_in(site)

    def end():
        if event == "logout":
            site.store.logout(session_id=site.sid, csrf_token=site.session.csrf_token)
        else:
            site.provider.now = site.session.expires_at

    site.during = end
    landing(await site.client.get("/"))
    assert len(site.checks) == 1


async def test_local_verification_precedes_introspection(site, monkeypatch):
    await sign_in(site)

    def reject(*args, **kwargs):
        raise InvalidToken()

    monkeypatch.setattr(authentication, "verify_access_token", reject)
    landing(await site.client.get("/"))
    assert not site.checks


@pytest.mark.parametrize("changes", [
    {"device_trusted": False}, {"device_trusted": 1},
    {"realm_access": {"roles": "admin"}}, {"exp": 1},
])
async def test_inconsistent_session_claims(site, monkeypatch, changes):
    await sign_in(site)
    verify = authentication.verify_access_token

    def changed(*args, **kwargs):
        return {**verify(*args, **kwargs), **changes}

    monkeypatch.setattr(authentication, "verify_access_token", changed)
    landing(await site.client.get("/"))
    with pytest.raises(SessionError):
        site.store.resolve(site.sid)


async def test_logout_after_refresh(site):
    await sign_in(site)
    page = await site.client.get("/")
    csrf = auth.CSRF_META.search(page.text).group(1)
    assert (await site.client.post("/auth/logout")).status_code == 400
    response = await site.client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 204
    landing(await site.client.get("/"))
    landing(await site.client.get("/", headers={"Cookie": f"ztx_session={site.sid}"}))
    assert len(site.checks) == 1


async def test_escaped_fields_and_isolated_browser(site):
    site.provider.access_overrides.update(
        preferred_username="<b>alice</b>", realm_access={"roles": ["<em>admin</em>"]}
    )
    await sign_in(site)
    page = await site.client.get("/")
    assert "&lt;b&gt;alice&lt;/b&gt;" in page.text
    assert "&lt;em&gt;admin&lt;/em&gt;" in page.text
    site.client.cookies.clear()
    landing(await site.client.get("/"))
    assert len(site.checks) == 1
