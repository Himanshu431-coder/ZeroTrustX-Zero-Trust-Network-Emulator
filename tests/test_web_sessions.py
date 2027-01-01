"""Session UI and loopback preview cases for WEB-4."""

import importlib.util
import json
import re
import time
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from app.web import render_dashboard

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def request_demo():
    spec = importlib.util.spec_from_file_location("preview_web4", ROOT / "tools/preview_web4.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with module.ThreadingHTTPServer(("127.0.0.1", 0), module.SessionPreview) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def send(path, case="normal", method="GET", csrf="preview-only"):
            client = HTTPConnection(*server.server_address, timeout=5)
            try:
                headers = {"Referer": "http://127.0.0.1/" + case, "X-CSRF-Token": csrf}
                client.request(method, path, headers=headers)
                result = client.getresponse()
                return result.status, result.getheader("X-Request-ID"), result.read().decode()
            finally:
                client.close()

        try:
            yield send
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_no_simulation_in_real_renderer():
    page = render_dashboard("test-secret")
    assert "Preview scenarios" not in page and "preview-only" not in page
    assert 'id="session-alert" role="status" hidden' in page
    assert 'id="advice" hidden' in page
    assert page.count("test-secret") == 1


@pytest.mark.parametrize("case,lifetime", [("normal", 300), ("expiry", 25)])
def test_preview_lifetime(request_demo, case, lifetime):
    start = int(time.time())
    status, _, page = request_demo("/" + case)
    assert status == 200 and "Simulation · Sample data" in page
    assert f'href="/{case}" aria-current="page"' in page
    expiry = int(re.search(r'data-expiry="(\d+)"', page)[1])
    assert start <= expiry - lifetime <= int(time.time())


@pytest.mark.parametrize("path", ["/favicon.ico", "/static/ztx.svg"])
def test_tab_icon(request_demo, path):
    status, _, svg = request_demo(path)
    assert status == 200 and svg.startswith("<svg")


@pytest.mark.parametrize("case,status,reason", [
    ("revoked", 401, "session not active"),
    ("audit", 503, "audit storage unavailable"),
    ("timeout", 504, "upstream timeout"),
])
@pytest.mark.parametrize("method,path", [("GET", "/a/records"), ("POST", "/b/items")])
def test_demo_failure(request_demo, case, status, reason, method, path):
    code, rid, body = request_demo(path, case, method)
    assert code == status
    assert json.loads(body) == {"reason": reason, "verdict": "DENY", "request_id": rid}


@pytest.mark.parametrize("case", ["revoked", "audit", "timeout", "logout"])
def test_csrf_precedes_simulated_error(request_demo, case):
    assert request_demo("/a/records", case, "POST", "wrong")[0] == 400


def test_sign_out(request_demo):
    assert request_demo("/auth/logout", "logout", "POST")[0] == 503
    assert request_demo("/auth/logout", "normal", "POST")[0] == 204
    assert request_demo("/auth/logout", "revoked", "POST")[0] == 204


def test_normal_demo(request_demo):
    assert request_demo("/a/records")[0] == 200
    assert request_demo("/b/items")[0] == 403
