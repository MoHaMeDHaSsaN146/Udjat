"""Local HTTP fixture for the read-only bypass capabilities.

Three protected routes that open under different normalizations or trusted
headers, a hardened twin that never opens, a route that opens for any header
(specificity control) and a public route.
"""
from __future__ import annotations

import http.server
import threading

NORMALIZED = {
    "/admin": {"/admin/.", "/admin/..;/", "/%2e/admin", "//admin", "/admin%2f"},
    "/staff/panel": {"/staff/panel/.", "//staff/panel", "/staff/panel/..;/"},
    "/internal/reports": {"/internal/reports%2f", "/internal%2freports"},
}
HEADER_OPEN = {
    "/admin": ("X-Forwarded-For", "127.0.0.1"),
    "/staff/panel": ("X-Original-URL", "/staff/panel"),
    "/internal/reports": ("X-Rewrite-URL", "/internal/reports"),
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        raw = self.path.split("?", 1)[0]
        status, body = self.route(raw, self.headers)
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @staticmethod
    def route(raw, headers):
        if raw == "/admin/hardened":
            return 403, "denied by middleware"
        if raw == "/admin/anyheader":
            if headers.get("X-Udjat-Control") or headers.get("X-Forwarded-For"):
                return 200, "LEAK"
            return 403, "denied"
        for base, opens in NORMALIZED.items():
            if raw in opens:
                return 200, f"PROTECTED {base}"
        for base, (name, value) in HEADER_OPEN.items():
            if raw == base:
                if (headers.get(name) or "").strip() == value:
                    return 200, f"PROTECTED {base}"
                return 403, "denied"
        if raw == "/public":
            return 200, "public page"
        return 404, "not found"


def start() -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"
