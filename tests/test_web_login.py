"""Check the public device gate without a running gateway or identity server."""

import os
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from app.web import render_device_login_page

BACKEND = Path(__file__).resolve().parents[1] / "backend"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.feed(render_device_login_page())
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def all(self, tag):
        return [attrs for name, attrs in self.tags if name == tag]

    def one(self, tag):
        [element] = self.all(tag)
        return element


@pytest.fixture
def page():
    return Page()


def test_rendering_is_stable_from_another_directory(tmp_path, monkeypatch):
    expected = render_device_login_page()
    monkeypatch.chdir(tmp_path)
    assert render_device_login_page() == expected
    assert expected.lower().startswith("<!doctype html>")
    assert expected.strip().endswith("</html>")
    assert expected.encode("utf-8").decode("utf-8") == expected


def test_fresh_import_without_configuration_or_network(tmp_path):
    code = """
import socket
def blocked(*args, **kwargs):
    raise AssertionError("unexpected network access")
socket.socket.connect = socket.create_connection = socket.getaddrinfo = blocked
from app.web import render_device_login_page
assert "/auth/login" in render_device_login_page()
"""
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
    env["PYTHONPATH"] = str(BACKEND)
    subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env, check=True)


def test_document(page):
    assert page.one("html")["lang"] == "en"
    assert {"charset": "utf-8"} in page.all("meta")
    assert any(m.get("name") == "viewport" and "device-width" in m["content"]
               for m in page.all("meta"))
    assert "<title>Verify device registration | ZeroTrustX</title>" in render_device_login_page()
    assert len(page.all("h1")) == 1
    assert all(icon.get("aria-hidden") == "true" for icon in page.all("svg"))


def test_form_posts_only_device_credentials(page):
    form = page.one("form")
    assert form["action"] == "/auth/login"
    assert form["method"].lower() == "post"
    assert form["enctype"] == "application/x-www-form-urlencoded"
    assert form.get("target", "_self") == "_self"
    assert sorted(i["name"] for i in page.all("input")) == ["device_id", "registration_token"]
    assert not page.all("textarea") and not page.all("select")
    [button] = [b for b in page.all("button") if b.get("type") == "submit"]
    assert button["type"] == "submit" and "name" not in button
    assert "Continue to Keycloak" in render_device_login_page()
    assert all("formaction" not in attrs for _, attrs in page.tags)


@pytest.mark.parametrize("name,kind", [("device_id", "text"), ("registration_token", "password")])
def test_fields(page, name, kind):
    [field] = [i for i in page.all("input") if i["name"] == name]
    assert field["type"] == kind and "required" in field
    assert "disabled" not in field and not field.get("value")
    assert field["autocomplete"] == "off" and field["spellcheck"] == "false"
    assert [label["for"] for label in page.all("label")].count(field["id"]) == 1


def test_secrets_are_never_rendered(monkeypatch):
    for name in ("LAB_DEVICE_REGISTRATION_TOKEN", "LAB_DEVICE_REGISTRY", "PEP_DB_PASSWORD",
                 "PEP_CLIENT_SECRET", "LAB_DEVICE_CLIENT_SECRET"):
        monkeypatch.setenv(name, "synthetic-private-material")
    html = render_device_login_page().lower()
    for value in ("synthetic-private-material", "ztx_session", "ztx_login", "access_token",
                  "id_token", "refresh_token", "localstorage", "sessionstorage", "keycloak:8080"):
        assert value not in html


def test_only_local_assets(page):
    assert page.one("link") == {"rel": "stylesheet", "href": "/static/styles.css"}
    for name, attrs in page.tags:
        assert name not in {"base", "iframe", "style", "object", "embed"}
        assert not any(k.startswith("on") for k in attrs)
        assert "style" not in attrs
        if name != "script":
            assert "src" not in attrs
        if name != "link":
            assert attrs.get("href", "#").startswith("#")
    css = (BACKEND / "app/web/static/styles.css").read_text(encoding="utf-8").lower()
    assert "@media" in css and ":focus-visible" in css
    assert all(term not in css for term in ("@import", "url(", "http:", "https:"))


def test_toggle_is_optional_and_never_submits(page):
    [toggle] = [b for b in page.all("button") if b.get("type") == "button"]
    assert toggle["aria-controls"] == "token" and "name" not in toggle
    assert toggle["aria-label"] == "Show registration token"
    assert "hidden" in toggle


def test_only_local_script_and_no_persistence(page):
    assert page.one("script") == {"src": "/static/login.js", "defer": None}
    js = (BACKEND / "app/web/static/login.js").read_text(encoding="utf-8").lower()
    for term in ("localstorage", "sessionstorage", "indexeddb", "document.cookie",
                 "fetch(", "xmlhttprequest", "sendbeacon", "console.", "preventdefault"):
        assert term not in js


def test_lab_csp_and_referrer(page):
    [policy] = [m["content"] for m in page.all("meta")
                if m.get("http-equiv") == "Content-Security-Policy"]
    assert {part.strip() for part in policy.split(";")} == {
        "default-src 'none'", "base-uri 'none'", "style-src 'self'",
        "script-src 'self'", "img-src 'self'", "form-action 'self' http://localhost:8080",
    }
    assert {"name": "referrer", "content": "same-origin"} in page.all("meta")


def test_recovery_message_is_generic_and_starts_hidden():
    normal = render_device_login_page()
    failed = render_device_login_page(login_failed=True)
    assert 'role="alert" hidden' in normal
    assert failed == normal.replace('role="alert" hidden', 'role="alert"')
    assert "Sign-in failed." in failed and "lab administrator" in failed
    assert "device not registered" not in failed.lower()


def test_help_without_javascript(page):
    assert page.one("details") == {} and page.one("summary") == {}
    assert "Never share your token" in render_device_login_page()


def test_input_border_contrast():
    css = (BACKEND / "app/web/static/styles.css").read_text(encoding="utf-8")
    assert "border: 1px solid #67819c" in css and "--panel: #101e30" in css

    def luminance(color):
        rgb = [value / 255 for value in bytes.fromhex(color)]
        linear = [v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4 for v in rgb]
        return sum(x * y for x, y in zip(linear, (.2126, .7152, .0722)))

    assert (luminance("67819c") + .05) / (luminance("101e30") + .05) >= 3
