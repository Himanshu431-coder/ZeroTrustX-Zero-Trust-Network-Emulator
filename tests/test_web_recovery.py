"""Browser recovery pages preserve the gateway's authentication decisions."""

import re

import httpx
import pytest

from app.api import main
from app.auth import login as login_module
from app.web import recovery

if __package__:
    from . import test_api_auth_routes as auth
else:
    import test_api_auth_routes as auth

app_env = auth.app_env
alice = auth.alice
signing_key = auth.signing_key
anyio_backend = auth.anyio_backend
pytestmark = pytest.mark.anyio


@pytest.fixture
async def browser(app_env):
    async with auth.running(main.create_app(web_enabled=True)) as client:
        yield client


def check_page(response, status, title):
    assert response.status_code == status
    assert title in response.text
    assert f"HTTP {status}" in response.text
    request_id = response.headers["x-request-id"]
    assert re.fullmatch("[0-9a-f]{32}", request_id)
    assert f"<code>{request_id}</code>" in response.text
    assert 'href="/"' in response.text
    assert "<form" not in response.text and "<script" not in response.text
    assert "ztx-csrf-token" not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in response.headers["content-security-policy"]


async def test_registration_rejected(browser, app_env, capsys):
    response = await browser.post(
        "/auth/login", headers=auth.FORM_HEADERS,
        data={"device_id": "private-device", "registration_token": "private-input"},
    )
    check_page(response, 403, "Device verification failed")
    assert not app_env.keycloak.requests and not browser.cookies
    event, = auth.events(capsys)
    assert event["event"] == "login_refused"
    assert event["request_id"] == response.headers["x-request-id"]
    for value in ("private-device", "private-input"):
        assert value not in response.text and value not in str(event)
    assert (await browser.get("/")).status_code == 200


async def test_bad_origin(browser):
    response = await browser.post("/auth/login", content=auth.FORM)
    check_page(response, 400, "Start a new sign-in")
    assert auth.REG_TOKEN not in response.text


@pytest.mark.parametrize("failure,status,title", [
    ("state", 400, "Sign-in interrupted"),
    ("provider", 503, "Sign-in service unavailable"),
    ("internal", 500, "Sign-in could not finish"),
])
async def test_callback_cleanup(browser, app_env, monkeypatch, failure, status, title):
    start, state, code = await auth.login(browser, app_env.keycloak)
    assert start.status_code == 303
    if failure == "state":
        state = "invalid-state-value"
    elif failure == "provider":
        app_env.keycloak.error = httpx.ConnectError("private-detail")
    else:
        async def broken(*args, **kwargs):
            raise RuntimeError("private-detail")

        monkeypatch.setattr(login_module, "exchange_authorization_code", broken)
    response = await browser.get("/auth/callback", params={"state": state, "code": code})
    check_page(response, status, title)
    assert "max-age=0" in auth.cookie_line(response, auth.LOGIN_COOKIE)
    assert auth.LOGIN_COOKIE not in browser.cookies
    assert auth.SESSION_COOKIE not in browser.cookies
    for value in (state, code, "private-detail", auth.LAB_SECRET):
        assert value not in response.text


async def test_template_failure_preserves_rejection(app_env, monkeypatch):
    def broken(*args):
        raise RuntimeError("private-detail")

    monkeypatch.setattr(recovery, "render_auth_failure", broken)
    async with auth.running(main.create_app(web_enabled=True)) as client:
        await auth.login(client, app_env.keycloak)
        response = await client.get("/auth/callback")
        assert response.status_code == 400
        assert "login transaction invalid" in response.text
        assert "private-detail" not in response.text
        assert auth.LOGIN_COOKIE not in client.cookies


async def test_recovery_assets(browser):
    css = await browser.get("/static/recovery.css")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert (await browser.get("/static/recovery.html")).status_code == 404


async def test_api_only_error_unchanged(alice):
    response = await alice.post("/auth/login", content=auth.FORM)
    assert response.status_code == 400
    assert "<p>csrf validation failed</p>" in response.text
    assert "recovery.css" not in response.text


@pytest.mark.parametrize("value", ["", "a" * 31, "F" * 32, "<script>"])
def test_rejects_invalid_identifiers(value):
    with pytest.raises(ValueError):
        recovery.render_auth_failure(403, "device not registered", value)
