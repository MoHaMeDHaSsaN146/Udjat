"""Deliberately vulnerable lab for three Lab Prep Talk classes.

Run:  python labs/cache-csrf-hostheader-lab/app.py
Bind: LAB_HOST (default 0.0.0.0), LAB_PORT (default 80)

Ground truth is in ground_truth.json. Everything is local, state is in memory,
and the only outbound action is none: reflected hosts are never contacted.
"""

from __future__ import annotations

import html
import json
import os
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = os.environ.get("LAB_HOST", "0.0.0.0")
PORT = int(os.environ.get("LAB_PORT", "80"))
HERE = Path(__file__).resolve().parent
CACHE_TTL = 30
CACHEABLE = {"/", "/vuln/cache"}
LOCK = threading.RLock()
CACHE: dict[str, tuple[float, int, dict[str, str], bytes]] = {}
SESSIONS: dict[str, str] = {}
USERS = {"alice": {"password": "password", "email": "alice@lab.test"}}
RESET_TOKENS: dict[str, str] = {}
RESET_USED: set[str] = set()
MAILBOX: list[str] = []
ACCESS: list[dict] = []

PAGE = """<!doctype html><html><head><title>{title}</title>
<script src="http://{fwd}/resources/js/tracking.js"></script></head><body>
<h1>{title}</h1>{body}</body></html>"""


def page(title: str, body: str, fwd: str) -> str:
    return PAGE.format(title=html.escape(title), body=body,
                       fwd=html.escape(fwd, quote=True))


def cache_state(headers: dict[str, str]) -> str:
    value = (headers.get("x-cache") or headers.get("cf-cache-status") or "").strip().lower()
    return value


class Handler(BaseHTTPRequestHandler):
    server_version = "UdjatLab/1.0"
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------- plumbing
    def log_message(self, fmt, *args):
        pass

    def _send(self, status: int, body: bytes, headers: dict[str, str]):
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _cookie(self) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                return value
        return ""

    def _user(self) -> str:
        with LOCK:
            return SESSIONS.get(self._cookie(), "")

    def _read_form(self) -> dict[str, str]:
        length = min(int(self.headers.get("Content-Length") or 0), 100_000)
        body = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}

    def _record(self, status: int, cache: str = ""):
        with LOCK:
            ACCESS.append({"method": self.command, "path": self.path,
                           "host": self.headers.get("Host", ""),
                           "xfh": self.headers.get("X-Forwarded-Host", ""),
                           "status": status, "cache": cache,
                           "origin": self.headers.get("Origin", "")})

    # ------------------------------------------------------------- dispatch
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_OPTIONS(self):
        self._send(204, b"", {"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_TRACE(self):
        body = f"{self.command} {self.path} {self.request_version}\r\n".encode()
        self._send(200, body, {"Content-Type": "message/http"})

    def _dispatch(self, method: str):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path == "/__lab/state":
            return self._lab_state()
        if path in CACHEABLE and method == "GET":
            return self._cached_get(path)
        status, headers, body = self._origin(method, path, query)
        self._record(status)
        self._send(status, body, headers)

    # --------------------------------------------------------------- cache
    def _cached_get(self, path: str):
        key = self.path
        now = time.time()
        with LOCK:
            entry = CACHE.get(key)
            if entry and entry[0] > now:
                _, status, headers, body = entry
                headers = dict(headers)
                headers["X-Cache"] = "HIT"
                headers["Age"] = str(max(0, int(now - (entry[0] - CACHE_TTL))))
                self._record(status, "HIT")
                return self._send(status, body, headers)
        status, headers, body = self._origin("GET", path, {})
        headers = dict(headers)
        headers["X-Cache"] = "MISS"
        headers["Cache-Control"] = f"public, max-age={CACHE_TTL}"
        headers["Age"] = "0"
        with LOCK:
            CACHE[key] = (now + CACHE_TTL, status, dict(headers), body)
        self._record(status, "MISS")
        self._send(status, body, headers)

    # -------------------------------------------------------------- origin
    def _origin(self, method: str, path: str, query: dict[str, list[str]]):
        fwd = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "127.0.0.1"
        if method == "GET" and path == "/":
            body = page("Udjat Lab home", """
<p>Cache-poisoning target. The script import below is built from the
X-Forwarded-Host header and the page is stored by a path-keyed cache.</p>
<ul>
<li><a href="/login">Login</a></li>
<li><a href="/forgot-password?username=alice">Forgot password</a></li>
<li><a href="/profile">Profile</a></li>
<li><a href="/vuln/cache">Cache demo</a></li>
<li><a href="/static/app.js">App script</a></li>
</ul>""", fwd).encode()
            return 200, {"Content-Type": "text/html; charset=utf-8",
                         "Vary": "User-Agent",
                         "Set-Cookie": "lab_tracker=guest; Path=/"}, body
        if method == "GET" and path == "/vuln/cache":
            body = page("Cache demo", f"<p>fwd={html.escape(fwd)}</p>", fwd).encode()
            return 200, {"Content-Type": "text/html; charset=utf-8"}, body
        if path == "/resources/js/tracking.js":
            return 200, {"Content-Type": "application/javascript"}, b"console.log('lab tracking');\n"
        if path == "/static/app.js":
            return 200, {"Content-Type": "application/javascript"}, b"fetch('/api/cors');\n"
        if path == "/api/cors":
            origin = self.headers.get("Origin", "")
            headers = {"Content-Type": "application/json"}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            return 200, headers, b'{"ok":true,"data":"lab"}'
        if path == "/robots.txt":
            return 200, {"Content-Type": "text/plain"}, b"Allow: /\nSitemap: http://127.0.0.1/sitemap.xml\n"
        if path == "/sitemap.xml":
            body = (b"<?xml version='1.0'?><urlset><url><loc>"
                    b"http://127.0.0.1/</loc></url><url><loc>"
                    b"http://127.0.0.1/forgot-password</loc></url></urlset>")
            return 200, {"Content-Type": "application/xml"}, body
        if path == "/login":
            if method == "POST":
                form = self._read_form()
                user = form.get("username", "")
                if USERS.get(user, {}).get("password") == form.get("password"):
                    sid = secrets.token_hex(12)
                    with LOCK:
                        SESSIONS[sid] = user
                    return 302, {"Location": "/profile",
                                 "Set-Cookie": f"sid={sid}; Path=/; SameSite=Lax"}, b""
                return 200, {"Content-Type": "text/html"}, b"<p>Invalid login</p>"
            return 200, {"Content-Type": "text/html"}, page(
                "Login", """<form method="post" action="/login">
<input name="username"><input type="password" name="password">
<button>Login</button></form><p>alice / password</p>""", fwd).encode()
        if path == "/logout":
            with LOCK:
                SESSIONS.pop(self._cookie(), None)
            return 302, {"Location": "/"}, b""
        if path == "/profile":
            user = self._user()
            if not user:
                return 302, {"Location": "/login"}, b""
            email = html.escape(USERS[user]["email"])
            return 200, {"Content-Type": "text/html"}, page(
                "Profile", f"<p id='email'>Current email: {email}</p>"
                "<ul><li><a href='/profile/email'>Change email</a></li>"
                "<li><a href='/profile/email-safe'>Change email (safe)</a></li>"
                "<li><a href='/logout'>Logout</a></li></ul>", fwd).encode()
        if path == "/profile/email":
            user = self._user()
            if not user:
                return 302, {"Location": "/login"}, b""
            if method == "POST":
                form = self._read_form()
                USERS[user]["email"] = form.get("email", "")[:200]
                self._record(200)
                return 200, {"Content-Type": "text/html"}, page(
                    "Email updated", f"<p>email={html.escape(USERS[user]['email'])}</p>",
                    fwd).encode()
            return 200, {"Content-Type": "text/html"}, page(
                "Change email", """<form method="post" action="/profile/email">
<input name="email" value="alice@lab.test"><button>Change</button></form>""",
                fwd).encode()
        if path == "/profile/email-safe":
            user = self._user()
            if not user:
                return 302, {"Location": "/login"}, b""
            if method == "POST":
                form = self._read_form()
                expected = SESSIONS.get(self._cookie(), "")
                if form.get("csrf") != expected + ":token":
                    return 403, {"Content-Type": "text/html"}, b"<p>CSRF token rejected</p>"
                USERS[user]["email"] = form.get("email", "")[:200]
                return 200, {"Content-Type": "text/html"}, page(
                    "Email updated", "<p>safe endpoint accepted</p>", fwd).encode()
            return 200, {"Content-Type": "text/html"}, page(
                "Change email (safe)", """<form method="post"
action="/profile/email-safe"><input name="email" value="alice@lab.test">
<input type="hidden" name="csrf" value="token">
<button>Change</button></form>""", fwd).encode()
        if path == "/forgot-password":
            username = (query.get("username") or [""])[0]
            if method == "POST":
                username = self._read_form().get("username", "")
                token = secrets.token_hex(10)
                with LOCK:
                    RESET_TOKENS[token] = username
                host = self.headers.get("Host") or "127.0.0.1"
                link = f"http://{host}/reset-password?temp-forgot-password-token={token}"
                with LOCK:
                    MAILBOX.append(f"to={username} link={link}\n")
                    (HERE / "mailbox.log").open("a", encoding="utf-8").write(
                        f"to={username} link={link}\n")
                return 200, {"Content-Type": "text/html"}, page(
                    "Reset sent", "<p>If the account exists, mail was sent.</p>",
                    fwd).encode()
            return 200, {"Content-Type": "text/html"}, page(
                "Forgot password",
                "<form method='post' action='/forgot-password'>"
                f"<input name='username' value='{html.escape(username)}'>"
                "<button>Send reset</button></form>", fwd).encode()
        if path == "/forgot-password-safe":
            if method == "POST":
                token = secrets.token_hex(10)
                with LOCK:
                    RESET_TOKENS[token] = self._read_form().get("username", "")
                    MAILBOX.append(
                        "to=safe link=http://127.0.0.1/reset-password"
                        f"?temp-forgot-password-token={token}\n")
                return 200, {"Content-Type": "text/html"}, page(
                    "Reset sent", "<p>safe endpoint uses a constant host</p>", fwd).encode()
            return 200, {"Content-Type": "text/html"}, page(
                "Forgot password (safe)",
                "<form method='post' action='/forgot-password-safe'>"
                "<input name='username'><button>Send</button></form>", fwd).encode()
        if path == "/reset-password":
            token = (query.get("temp-forgot-password-token") or [""])[0]
            with LOCK:
                user = RESET_TOKENS.pop(token, "")
                if not user or token in RESET_USED:
                    return 400, {"Content-Type": "text/html"}, b"<p>bad token</p>"
                RESET_USED.add(token)
            return 200, {"Content-Type": "text/html"}, page(
                "Reset", f"<p>token accepted for {html.escape(user)} (lab only)</p>",
                fwd).encode()
        return 404, {"Content-Type": "text/html"}, b"<p>not found</p>"

    # ----------------------------------------------------------- lab state
    def _lab_state(self):
        if self.client_address[0] not in ("127.0.0.1", "::1"):
            return self._send(404, b"not found", {"Content-Type": "text/plain"})
        with LOCK:
            data = {"users": USERS, "mailbox": MAILBOX[-10:],
                    "cache_keys": sorted(CACHE),
                    "access": ACCESS[-200:],
                    "sessions": len(SESSIONS)}
        body = json.dumps(data, indent=2).encode()
        self._send(200, body, {"Content-Type": "application/json"})


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"lab listening on http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
