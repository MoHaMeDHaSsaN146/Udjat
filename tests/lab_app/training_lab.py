"""Decision 17.11: one loopback training lab for the ground-truth stage.

Python-only (Windows/Linux), binds 127.0.0.1:0, canary data, synthetic
users. Three modes:

- ``vulnerable``: reflects a query param, answers GraphQL introspection,
  keeps the pre-login session id across POST /login, echoes any
  ``redirect_uri``, ships an nginx banner + WordPress body marker + a
  canary WAF header.
- ``secure``: hardened twins (rotates the session id, rejects foreign
  redirect_uri with 400, introspection disabled).
- ``bare``: no fingerprints at all (negative controls: tech unknown,
  no WAF).

Every response is logged so the ground-truth harness can enforce the
per-fixture request caps. Nothing here talks to anything but loopback.
"""
from __future__ import annotations

import json
import threading
import urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODES = ("vulnerable", "secure", "bare")

CANARY_USERS = {
    "alice": {"password": "alice-lab-pass", "role": "user", "tenant": "tenant-a"},
    "bob": {"password": "bob-lab-pass", "role": "user", "tenant": "tenant-b"},
}
CANARY_TENANT_DATA = {
    "tenant-a": "CANARY-TENANT-A-3f19",
    "tenant-b": "CANARY-TENANT-B-77c2",
}
LFI_CANARY = "CANARY-REPORT-91b4"
DOWNLOAD_ALLOWED = ("report.txt", "help.txt")
OAUTH_ALLOWED_REDIRECT = "https://client.example.test/callback"
WAF_BLOCK_BODY = ("Cloudflare Ray ID: canary\n"
                  "Sorry, you have been blocked")
CSRF_403_BODY = "CSRF token missing or session expired"

_PRE_COOKIE = "labsid=pre-2f1c"


class _LabServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler_cls, mode: str):
        super().__init__(addr, handler_cls)
        self.mode = mode
        self.requests: list[dict] = []
        self.lock = threading.Lock()
        self.cookie_serial = 0

    def log_new_cookie(self) -> str:
        with self.lock:
            self.cookie_serial += 1
            return f"labsid=post-{self.cookie_serial}"


def _make_handler(mode: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "nginx/1.18.0"
        sys_version = ""

        def log_message(self, *args):  # silence stderr noise
            pass

        # bare mode must not advertise a Server header at all
        def send_response(self, code, message=None):
            self.send_response_only(code, message)
            if mode != "bare":
                self.send_header("Server", self.server_version)
            self.send_header("Date", self.date_time_string())

        def _record(self, body: bytes) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            with self.server.lock:
                self.server.requests.append({
                    "method": self.command,
                    "path": parsed.path,
                    "query": parsed.query,
                    "bytes": len(body),
                })

        def _send(self, code: int, body: str = "",
                  ctype: str = "text/html; charset=utf-8",
                  cookies: tuple[str, ...] = (),
                  extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if mode != "bare":
                self.send_header("X-Sucuri-Id", "training-lab")
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            data = body.encode("utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        # ------------------------------------------------------------- GET
        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            qs = dict(urllib.parse.parse_qsl(parsed.query))
            self._record(b"")
            if parsed.path == "/":
                if mode == "bare":
                    self._send(200, "<html><body>plain training target"
                                    "</body></html>")
                else:
                    self._send(200, "<html><title>Training lab</title>"
                                    "<body>wp-content theme canary target"
                                    "</body></html>")
            elif parsed.path == "/login":
                self._send(200,
                           '<html><body><h1>Please log in</h1>'
                           '<form method="post" action="/login">'
                           '<input type="hidden" name="csrf_token" value="lab-csrf">'
                           '<input type="text" name="username">'
                           '<input type="password" name="password">'
                           '</form></body></html>',
                           cookies=(_PRE_COOKIE,))
            elif parsed.path == "/oauthx":
                self._send(200, "<html><body>OAuth authorize endpoint "
                                "documentation. Use the client library.</body></html>")
            elif parsed.path in ("/login-help", "/help"):
                self._send(200, "<html><body>Account help page — contact "
                                "the administrator.</body></html>")
            elif parsed.path == "/oauth/authorize":
                redirect = qs.get("redirect_uri", "")
                if mode == "secure":
                    if redirect == OAUTH_ALLOWED_REDIRECT:
                        self._send(302, "", extra={"Location":
                                   redirect + "?code=lab-code"})
                    else:
                        self._send(400, "invalid redirect_uri")
                else:
                    self._send(302, "", extra={"Location": redirect})
            elif parsed.path == "/reflect":
                self._send(200, "<html><body>query:" +
                                qs.get("q", "") + "</body></html>")
            elif parsed.path == "/download":
                name = qs.get("file", "")
                if name in DOWNLOAD_ALLOWED:
                    self._send(200, f"report: {LFI_CANARY}",
                               ctype="text/plain; charset=utf-8")
                else:
                    self._send(400, "traversal blocked")
            elif parsed.path == "/waf-blocked":
                self._send(403, WAF_BLOCK_BODY)
            elif parsed.path == "/csrf":
                self._send(403, CSRF_403_BODY)
            elif parsed.path == "/limited":
                self._send(429, "too many requests")
            else:
                self._send(404, "not found")

        def do_OPTIONS(self):
            self._record(b"")
            self._send(200, "", extra={"Allow": "GET, POST, HEAD, OPTIONS"})

        # ------------------------------------------------------------ POST
        def do_POST(self):
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            self._record(body)
            if parsed.path == "/login":
                form = dict(urllib.parse.parse_qsl(
                    body.decode("utf-8", "replace")))
                user = form.get("username") or form.get("user") or ""
                password = form.get("password") or form.get("pass") or ""
                account = CANARY_USERS.get(user)
                if account and account["password"] == password:
                    if mode == "secure":
                        cookie = self.server.log_new_cookie()
                    else:
                        cookie = _PRE_COOKIE
                    self._send(200, f"welcome {user}",
                               cookies=(cookie,))
                else:
                    self._send(403, "invalid credentials")
            elif parsed.path == "/graphql":
                try:
                    payload = json.loads(body.decode("utf-8", "replace") or "{}")
                except ValueError:
                    payload = {}
                query = str(payload.get("query", ""))
                if mode == "secure":
                    self._send(400, json.dumps(
                        {"errors": [{"message": "introspection disabled"}]}),
                        ctype="application/json")
                elif "__typename" in query:
                    self._send(200, json.dumps(
                        {"data": {"__typename": "Query"}}),
                        ctype="application/json")
                else:
                    self._send(405, "unsupported")
            else:
                self._send(404, "not found")

    return Handler


@dataclass
class LabHandle:
    host: str
    mode: str
    _server: _LabServer
    _thread: threading.Thread
    requests: list = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://{self.host}"

    @property
    def request_count(self) -> int:
        with self._server.lock:
            return len(self._server.requests)

    def requests_since(self, start: int) -> list[dict]:
        with self._server.lock:
            return list(self._server.requests[start:])

    def request_count_for(self, path: str) -> int:
        return sum(1 for r in self.requests_since(0) if r["path"] == path)


@contextmanager
def training_lab(mode: str = "vulnerable"):
    if mode not in MODES:
        raise ValueError(f"unknown lab mode {mode!r}")
    server = _LabServer(("127.0.0.1", 0), _make_handler(mode), mode)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host = f"127.0.0.1:{server.server_address[1]}"
    handle = LabHandle(host=host, mode=mode, _server=server, _thread=thread,
                       requests=server.requests)
    try:
        yield handle
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
