"""A real login-gated target for the dual-mode rule.

Nothing here is a marker string: the server genuinely answers differently to an
anonymous client and to a client carrying the lab's session cookie.

    GET /          public index (links to the routes below)
    GET /public    public page
    GET /account   302 -> /login?next=/account anonymously, 200 "My account" with the cookie
    GET /admin     401 anonymously, 200 "Admin panel" with the cookie
    GET /api/me    401 JSON anonymously, 200 JSON with the cookie
    GET /health    200 plain text

The cookie value is fixed (``session=alice-lab``) so an operator session can
be saved for it; a real app issues that value at login, which is exactly what
the session store represents.
"""

from __future__ import annotations

import argparse
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VALID = "alice-lab"
INDEX = (b"<html><head><title>Lab index</title></head><body>"
         b"<a href=\"/public\">public</a> <a href=\"/account\">account</a> "
         b"<a href=\"/admin\">admin</a> <a href=\"/api/me\">me</a></body></html>")


def _cookie_sid(header: str) -> str:
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == "session":
            return value
    return ""


class Handler(BaseHTTPRequestHandler):
    server_version = "RecallLabModes/1.0"

    def log_message(self, *args):  # keep the lab quiet
        return

    def _send(self, status: int, body: bytes = b"", headers=None):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload, headers=None):
        self._send(status, json.dumps(payload).encode(),
                   {"Content-Type": "application/json", **(headers or {})})

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        authed = _cookie_sid(self.headers.get("Cookie") or "") == VALID
        if path == "/":
            return self._send(200, INDEX)
        if path == "/health":
            return self._send(200, b"ok", {"Content-Type": "text/plain"})
        if path == "/public":
            return self._send(200, b"<html><title>Public</title>"
                                   b"<body>Anyone can read this.</body></html>")
        if path == "/account":
            if not authed:
                return self._send(302, b"",
                                  {"Location": "/login?next=/account"})
            return self._send(200, b"<html><title>My account</title>"
                                   b"<body>alice@lab.test</body></html>")
        if path == "/admin":
            if not authed:
                return self._send(401, b"<html><title>Login required</title>"
                                       b"<body>authentication required</body></html>",
                                  {"WWW-Authenticate": 'Basic realm="lab"'})
            return self._send(200, b"<html><title>Admin panel</title>"
                                   b"<body>Users: alice, bob</body></html>")
        if path == "/api/me":
            if not authed:
                return self._json(401, {"error": "authentication required"},
                                  {"WWW-Authenticate": 'Bearer realm="lab"'})
            return self._json(200, {"email": "alice@lab.test", "role": "admin"})
        if path == "/login":
            return self._send(200, b"<html><title>Sign in</title>"
                                   b"<form method=\"post\"><input name=\"user\">"
                                   b"</form></html>")
        return self._send(404, b"<html><title>Not Found</title></html>")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"crawl-modes lab on http://127.0.0.1:{srv.server_address[1]}", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
