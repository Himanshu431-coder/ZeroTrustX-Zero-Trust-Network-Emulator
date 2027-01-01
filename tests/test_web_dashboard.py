"""Dashboard rendering and gateway contract checks."""

from html.parser import HTMLParser

import pytest

from app.web import render_dashboard


class Tags(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_callback_contract():
    html = render_dashboard("fixture-secret")
    assert '<meta name="ztx-csrf-token" content="fixture-secret">' in html
    assert html.count("fixture-secret") == 1
    assert html.count("Unavailable") == 4
    assert 'data-expiry=""' in html
    assert "Trusted" not in html


def test_signed_in_fields():
    html = render_dashboard("test", username="alice", roles=["reader", "writer"],
                            device_trusted=True, expires_at=1800000000)
    for expected in ("alice", "reader, writer", "Trusted", 'data-expiry="1800000000"'):
        assert expected in html


def test_false_and_empty_are_distinct_from_unknown():
    html = render_dashboard("test", roles=[], device_trusted=False, expires_at=0)
    assert "Untrusted" in html and "No roles" in html and 'data-expiry="0"' in html


def test_field_escaping():
    text = '"><img src=x onerror=oops>'
    page = Tags(render_dashboard(text, username=text, roles=[text]))
    assert not any(tag == "img" for tag, _ in page.tags)
    assert any(a.get("content") == text for _, a in page.tags)


@pytest.mark.parametrize("value", ["", " ", None, 42])
def test_invalid_csrf(value):
    with pytest.raises(ValueError):
        render_dashboard(value)


@pytest.mark.parametrize("fields", [
    {"username": ""}, {"roles": "admin"}, {"roles": [42]}, {"device_trusted": 1},
    {"device_trusted": "true"}, {"expires_at": True}, {"expires_at": -1},
    {"expires_at": float("nan")}, {"expires_at": float("inf")},
    {"logout_url": "https://other.example/logout"},
])
def test_reject_invalid_fields(fields):
    with pytest.raises(ValueError):
        render_dashboard("test", **fields)


def test_local_assets_only():
    page = Tags(render_dashboard("test"))
    assert [a["src"] for _, a in page.tags if "src" in a] == ["/static/dashboard.js"]
    assert [a["href"] for _, a in page.tags if "href" in a] == ["/static/dashboard.css"]
    assert all(not k.startswith("on") for _, attrs in page.tags for k in attrs)


def test_controls_start_disabled():
    page = Tags(render_dashboard("test"))
    buttons = [a for tag, a in page.tags if tag == "button"]
    assert {b["id"] for b in buttons} == {"logout", "items", "records"}
    assert all("disabled" in b for b in buttons)
