"""Browser response policies and accessible dashboard markup."""

from html.parser import HTMLParser

import pytest

from app.web import render_dashboard, render_device_login_page

if __package__:
    from . import test_web_continuity as continuity
else:
    import test_web_continuity as continuity

app_env = continuity.app_env
signing_key = continuity.signing_key
anyio_backend = continuity.anyio_backend
site = continuity.site


def check_headers(response):
    headers = response.headers
    assert headers["cache-control"] == "no-store"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    permissions = headers["permissions-policy"].split(", ")
    for feature in ("camera", "microphone", "geolocation", "clipboard-read"):
        assert feature + "=()" in permissions
    assert "clipboard-write=()" not in permissions
    policy = headers["content-security-policy"]
    assert "unsafe-" not in policy and "*" not in policy
    rules = dict(entry.strip().split(" ", 1) for entry in policy.split(";"))
    for name in ("default-src", "frame-ancestors", "object-src", "base-uri"):
        assert rules[name] == "'none'"
    return rules


@pytest.mark.anyio
@pytest.mark.parametrize("cookie", ["", "ztx_session=invalid"])
async def test_login_allows_lab_redirect(site, cookie):
    response = await site.client.get("/", headers={"Cookie": cookie})
    assert response.status_code == 200
    rules = check_headers(response)
    assert rules["form-action"] == "'self' http://localhost:8080"
    assert rules["script-src"] == "'self'"
    assert "connect-src" not in rules
    assert not site.provider.requests


@pytest.mark.anyio
async def test_callback_and_refresh_have_same_policy(site):
    start, state, code = await continuity.auth.login(site.client, site.provider)
    assert start.status_code == 303
    first = await site.client.get("/auth/callback", params={"state": state, "code": code})
    refresh = await site.client.get("/")
    assert first.status_code == refresh.status_code == 200
    rules = check_headers(first)
    assert rules == check_headers(refresh)
    assert rules["connect-src"] == rules["script-src"] == "'self'"
    assert rules["form-action"] == rules["worker-src"] == "'none'"
    assert refresh.headers["vary"] == "Cookie, Authorization"


@pytest.mark.anyio
@pytest.mark.parametrize("restore", [False, True])
async def test_recovery_does_not_enable_scripts(site, restore):
    if restore:
        await continuity.sign_in(site)
        site.active = "invalid"
        response = await site.client.get("/")
        assert response.status_code == 503
    else:
        response = await site.client.post(
            "/auth/login", headers=continuity.auth.FORM_HEADERS,
            data={"device_id": "unknown", "registration_token": "invalid"},
        )
        assert response.status_code == 403
    rules = check_headers(response)
    assert response.headers["referrer-policy"] == "no-referrer"
    assert rules["form-action"] == "'none'"
    assert "script-src" not in rules and "connect-src" not in rules


@pytest.mark.anyio
@pytest.mark.parametrize("url", ["/favicon.ico", "/static/dashboard.js", "/static/styles.css",
                                 "/static/ztx.svg", "/static/missing.js"])
async def test_asset_policy(site, url):
    response = await site.client.get(url)
    assert response.status_code == (404 if "missing" in url else 200)
    rules = check_headers(response)
    assert "script-src" not in rules
    assert rules["form-action"] == "'none'"


class Elements(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_login_skip_target():
    elements = Elements(render_device_login_page()).tags
    skip = next(attrs for tag, attrs in elements if tag == "a")
    assert skip["href"] == "#device"
    assert any(tag == "input" and attrs.get("id") == "device" for tag, attrs in elements)


@pytest.mark.parametrize("key,letter", [("records", "A"), ("items", "B")])
def test_service_controls_have_distinct_names(key, letter):
    elements = Elements(render_dashboard("sample")).tags
    assert any(tag == "article" and attrs.get("aria-labelledby") == key + "-title"
               for tag, attrs in elements)
    assert any(tag == "h2" and attrs.get("id") == key + "-title" for tag, attrs in elements)
    button = next(attrs for tag, attrs in elements if tag == "button" and attrs["id"] == key)
    assert button["aria-label"] == f"Send request to Service {letter}"
    assert "disabled" in button


def test_dashboard_focus_and_timer():
    elements = Elements(render_dashboard("sample")).tags
    ids = {attrs["id"]: attrs for _, attrs in elements if "id" in attrs}
    assert ids["workspace"]["tabindex"] == "-1"
    assert ids["time"]["role"] == "timer"
    assert ids["session-alert"]["aria-atomic"] == "true"
