"""WEB-3 interface and local demonstration checks. No external services."""

import importlib.util
import json
import re
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from app.web import render_dashboard

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "backend/app/web/static/dashboard.js").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def preview():
    spec = importlib.util.spec_from_file_location("preview_web3", ROOT / "tools/preview_web3.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with module.ThreadingHTTPServer(("127.0.0.1", 0), module.Preview) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(method, path, token=None):
            conn = HTTPConnection(*server.server_address, timeout=5)
            try:
                headers = {} if token is None else {"X-CSRF-Token": token}
                conn.request(method, path, headers=headers)
                response = conn.getresponse()
                return response.status, response.getheader("X-Request-ID"), response.read()
            finally:
                conn.close()

        try:
            yield request
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize("control,path", [("records", "/a/records"), ("items", "/b/items")])
def test_fixed_targets(control, path):
    html = render_dashboard("fixture")
    assert f'id="{control}-method" disabled' in html
    assert f'{control}: "{path}"' in SCRIPT
    assert html.count('<option value="GET">') == html.count('<option value="POST">') == 2
    assert html.count("fixture") == 1


def test_no_browser_storage_or_html_injection():
    for term in ("innerHTML", "insertAdjacentHTML", "localStorage", "sessionStorage",
                 "document.cookie", "Authorization", "console.log"):
        assert term not in SCRIPT


def test_preview_is_labelled(preview):
    status, _, html = preview("GET", "/")
    assert status == 200
    assert "Simulation · Sample data" in html.decode()
    assert b'data-url="/signed-out"' in html


@pytest.mark.parametrize("asset", ["dashboard.js", "dashboard.css"])
def test_assets(preview, asset):
    status, _, data = preview("GET", "/static/" + asset)
    assert status == 200 and data


def test_preview_read(preview):
    first, second = [preview("GET", "/a/records") for _ in range(2)]
    assert first[0] == second[0] == 200
    assert first[1] != second[1]


@pytest.mark.parametrize("method,path,token,status", [
    ("GET", "/b/items", None, 403),
    ("POST", "/a/records", "preview-only", 403),
    ("POST", "/b/items", "preview-only", 403),
    ("POST", "/a/records", None, 400),
    ("POST", "/b/items", "wrong", 400),
])
def test_preview_denial(method, path, token, status, preview):
    code, request_id, data = preview(method, path, token)
    assert code == status and re.fullmatch("[0-9a-f]{32}", request_id)
    reason = "csrf validation failed" if status == 400 else "no rule grants this action (deny by default)"
    assert json.loads(data) == {"request_id": request_id, "verdict": "DENY", "reason": reason}


def test_preview_logout(preview):
    assert preview("POST", "/auth/logout")[0] == 400
    assert preview("POST", "/auth/logout", "preview-only")[0] == 204
