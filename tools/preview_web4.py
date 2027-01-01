"""Loopback-only scenarios for the dashboard. Never starts the PEP."""

import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from preview_web3 import Preview, STATIC, ThreadingHTTPServer, render_dashboard

# These names select simulated responses only. No live authentication or records.
CASES = {
    "normal": "Normal",
    "expiry": "Short session",
    "revoked": "Revoked",
    "audit": "Audit outage",
    "timeout": "Timeout",
    "logout": "Logout failure",
}
ERRORS = {
    "revoked": (401, "session not active"),
    "audit": (503, "audit storage unavailable"),
    "timeout": (504, "upstream timeout"),
}


class SessionPreview(Preview):
    def scenario(self):
        # A same-origin preview page identifies the tab's selected example.
        # This is never used for authentication or authorization.
        source = urlsplit(self.headers.get("Referer", "")).path.strip("/")
        return source if source in CASES else "normal"

    def page(self, case):
        seconds = 25 if case == "expiry" else 300
        html = render_dashboard("preview-only", username="alice", roles=["service_a_user"],
                                device_trusted=True, expires_at=int(time.time()) + seconds)
        html = html.replace("Access gateway", "Simulation · Sample data")
        start = html.index('data-url="') + len('data-url="')
        html = html[:start] + "/signed-out" + html[html.index('"', start):]
        links = []
        for key, label in CASES.items():
            current = ' aria-current="page"' if key == case else ""
            links.append(f'<a href="/{key}"{current}>{label}</a>')
        nav = '<nav class="examples" aria-label="Preview scenarios">' + "".join(links) + "</nav>"
        self.reply(200, html.replace("</main>", nav + "</main>"), "text/html")

    def do_GET(self):
        path = self.path.strip("/")
        if path in CASES or self.path == "/":
            self.page(path or "normal")
        elif self.path in ("/favicon.ico", "/static/ztx.svg"):
            self.reply(200, (STATIC / "ztx.svg").read_text(encoding="utf-8"), "image/svg+xml")
        elif self.path in ("/a/records", "/b/items") and self.scenario() in ERRORS:
            self.deny(*ERRORS[self.scenario()])
        else:
            super().do_GET()

    def do_POST(self):
        case = self.scenario()
        if self.headers.get("X-CSRF-Token") != "preview-only":
            self.deny(400, "csrf validation failed")
        elif self.path == "/auth/logout" and case == "logout":
            self.reply(503)
        elif self.path in ("/a/records", "/b/items") and case in ERRORS:
            self.deny(*ERRORS[case])
        else:
            super().do_POST()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8766), SessionPreview) as server:
        print("Simulation only. Open http://127.0.0.1:8766/  |  Ctrl+C to stop")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
