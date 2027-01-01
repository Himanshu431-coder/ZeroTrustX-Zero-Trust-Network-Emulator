"""Layout checks for the four dashboard views."""

from html.parser import HTMLParser

import pytest

from app.web import render_dashboard


class Layout(HTMLParser):
    def __init__(self):
        super().__init__()
        self.targets = []
        self.elements = {}
        self.feed(render_dashboard("sample"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "data-view" in attrs:
            self.targets.append(attrs["data-view"])
        if "id" in attrs:
            assert attrs["id"] not in self.elements
            self.elements[attrs["id"]] = attrs


@pytest.mark.parametrize("view", ["overview", "services", "activity", "session"])
def test_view_targets(view):
    layout = Layout()
    assert layout.targets.count(view) == 1
    assert ("hidden" in layout.elements[view]) == (view != "overview")


def test_no_scenario_selector_in_gateway_html():
    html = render_dashboard("sample")
    assert "Preview scenarios" not in html
    assert "Simulation · Sample data" not in html
    assert 'class="examples"' not in html


def test_shortcuts_do_not_submit_requests():
    html = render_dashboard("sample")
    assert html.count('data-service="records"') == 1
    assert html.count('data-service="items"') == 1
    assert "<form" not in html


def test_activity_starts_empty():
    elements = Layout().elements
    assert "hidden" not in elements["empty"]
    assert "hidden" in elements["history"]


def test_display_fields_stay_escaped():
    html = render_dashboard("sample", username="<em>user</em>", roles=["<img>"])
    assert "<em>user</em>" not in html and "<img>" not in html
    assert "&lt;em&gt;user&lt;/em&gt;" in html and "&lt;img&gt;" in html
