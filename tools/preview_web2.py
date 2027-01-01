"""Loopback-only dashboard simulation. Run from the repository root."""

import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(ROOT))
from app.web import render_dashboard

STATIC = ROOT / "app/web/static"


class Preview(BaseHTTPRequestHandler):
    def reply(self, status, body="", kind="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Request-ID", uuid4().hex)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if self.path == "/":
            html = render_dashboard("preview-only", username="alice", roles=["service_a_user"],
                                    device_trusted=True, expires_at=int(time.time()) + 300)
            html = html.replace("Access gateway", "Simulation · Sample data")
            html = html.replace('data-url="http://localhost:8080/realms/ztx/protocol/openid-connect/logout?client_id=ztx-lab-device"', 'data-url="/signed-out"')
            self.reply(200, html, "text/html")
        elif self.path in ("/static/dashboard.css", "/static/dashboard.js"):
            kind = "text/css" if self.path.endswith(".css") else "text/javascript"
            self.reply(200, (STATIC / self.path.split("/")[-1]).read_text(encoding="utf-8"), kind)
        elif self.path in ("/a/records", "/b/items"):
            self.reply(200 if self.path == "/a/records" else 403)
        elif self.path == "/signed-out":
            self.reply(200, "Simulated sign-out complete. Return to / to restart the preview.")
        else:
            self.reply(404)

    def do_POST(self):
        if self.path == "/auth/logout" and self.headers.get("X-CSRF-Token") == "preview-only":
            self.reply(204)
        else:
            self.reply(400)


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8765), Preview) as server:
        print("Simulation only. Open http://127.0.0.1:8765/  |  Ctrl+C to stop")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
