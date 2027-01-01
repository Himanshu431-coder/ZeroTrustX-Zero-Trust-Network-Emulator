"""Rendered dashboard and client-side request safeguards."""

from pathlib import Path

import pytest

from app.web.dashboard import render_dashboard

JS = (Path(__file__).resolve().parents[1] / "backend/app/web/static/dashboard.js").read_text(
    encoding="utf-8"
)


@pytest.mark.parametrize("restored", [False, True])
def test_details_start_collapsed_and_empty(restored):
    page = render_dashboard("csrf-marker", restored=restored)
    details = page.split('<details id="request-details">')[1].split("</details>")[0]
    assert "<summary>Request details</summary>" in details
    for field in ("service", "operation", "duration", "time"):
        assert f'<dd id="request-{field}"></dd>' in details
    assert "csrf-marker" not in details


def test_write_dialog_is_labelled_and_contains_no_form_or_credentials():
    page = render_dashboard("csrf-marker", username="private-name")
    dialog = page.split('<dialog id="confirm-write"')[1].split("</dialog>")[0]
    for attribute in ("aria-labelledby", "aria-describedby"):
        target = dialog.split(f'{attribute}="')[1].split('"')[0]
        assert f'id="{target}"' in dialog
    for field in ("service", "path", "body", "actions"):
        assert dialog.count(f'id="write-{field}"') == 1
    assert all(text not in dialog for text in ("<form", "csrf-marker", "private-name"))


def test_confirmation_defaults_to_cancel_each_time():
    assert "cancel.autofocus = true" in JS
    assert JS.index('writeDialog.returnValue = "cancel"') < JS.index("writeDialog.showModal()")
    assert 'resolve(writeDialog.returnValue === "send")' in JS


def test_write_rechecks_session_before_sending_reviewed_body():
    assert 'byId("write-body").textContent = body' in JS
    after = JS.split("if (!await confirmWrite(key, body)) return;")[1].split("fetch(path, options)")[0]
    assert after.index("tick()") < after.index("if (ended || busy) return") < after.index("options.body = body")
    assert '"X-CSRF-Token": csrf' in after
    assert 'if (writeDialog.open) writeDialog.close("cancel")' in JS


def test_only_validated_header_value_is_copyable():
    assert 'response.headers.get("X-Request-ID")' in JS
    assert 'const id = /^[a-f0-9]{32}$/.test(raw) ? raw : ""' in JS
    trace = JS.split("function traceRow(id)")[1].split("function showResult")[0]
    assert trace.index("if (!id)") < trace.index("return row") < trace.index("clipboard.writeText(id)")
    assert "range.selectNodeContents(value)" in trace
    assert "selection.addRange(range)" in trace
    assert 'feedback.setAttribute("role", "status")' in trace


def test_latest_result_and_activity_share_copy_control():
    assert 'byId("trace").replaceChildren(traceRow(id))' in JS
    assert "row.append(stamp, info, traceRow(id))" in JS
    assert "list.children.length > 5" in JS


def test_browser_timing_excludes_confirmation():
    start = JS.index("const start = performance.now()")
    assert JS.index("await confirmWrite(") < start < JS.index("fetch(path, options)")
    assert 'timeZone: "Asia/Kolkata"' in JS
    assert "Browser elapsed" in render_dashboard("csrf-marker")


@pytest.mark.parametrize("unsafe", ["innerHTML", "localStorage", "sessionStorage"])
def test_request_history_stays_in_memory_as_text(unsafe):
    assert unsafe not in JS
