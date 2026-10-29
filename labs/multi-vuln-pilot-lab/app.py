"""Multi-vulnerability pilot lab: one stdlib server, one labelled route per
candidate from Lab Prep Talk (see LAB_TRIAGE.md next to this file's report).

Run:  python labs/multi-vuln-pilot-lab/app.py
Bind: LAB_HOST (default 0.0.0.0), LAB_PORT (default 80)

This is a diagnostic fixture, not a product clone. Real-product CVEs are
minimal HTTP-shape repros of the documented flaw; synthetic data only.
No outbound traffic is ever made by this app.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = os.environ.get("LAB_HOST", "0.0.0.0")
PORT = int(os.environ.get("LAB_PORT", "80"))
HERE = Path(__file__).resolve().parent
CACHE_TTL = 30
CACHEABLE = {"/", "/vuln/cache"}
CACHE: dict[str, tuple[float, int, dict[str, str], bytes]] = {}
SESSIONS: dict[str, str] = {}
RESET_TOKENS: dict[str, str] = {}
MAILBOX: list[str] = []
USERS = {"alice": {"password": "password", "email": "alice@lab.test"}}
TICKETS = [{"id": 1, "title": "synthetic ticket one"},
           {"id": 2, "title": "synthetic ticket two"}]
FILES = ["notes.txt", "backup.tar.gz", "upload.bin"]
DEFAULT_SUPERSET_KEY = b"\x02\x01thisismyscretkey\x01\x02\\e\\y\\y\\h"

PAGE = """<!doctype html><html><head><title>{title}</title>
<script src="http://{fwd}/resources/js/tracking.js"></script></head><body>
<h1>{title}</h1>{body}</body></html>"""

# Every route is linked from the home page so the crawler can reach it; the
# scan report records which ones it actually followed.
LINKS = """
<ul>
<li><a href="/cgi-bin/">Apache cgi-bin</a></li>
<li><a href="/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd">Apache traversal</a></li>
<li><a href="/struts/upload.action">Struts upload</a></li>
<li><a href="/spring/?name=demo">Spring binder</a></li>
<li><a href="/api/v2/cmdb/system/admin">Fortinet admin API</a></li>
<li><a href="/public/plugins/alertlist/plugin.json">Grafana plugin</a></li>
<li><a href="/public/plugins/alertlist/../../../../../VERSION">Grafana VERSION</a></li>
<li><a href="/api/v1/configuration/users/user-roles/user-role/rest-userrole1/web/web-bookmarks/bookmark">Ivanti bookmark API</a></li>
<li><a href="/api/index.php/v1/config/application?public=true">Joomla config API</a></li>
<li><a href="/login/">Superset login</a></li>
<li><a href="/php/ztp_gate.php/.js.map">PAN-OS ZTP</a></li>
<li><a href="/owa/auth/x.js">Exchange OWA</a></li>
<li><a href="/oauth/callback?next=/account">OAuth callback</a></li>
<li><a href="/account">Account</a></li>
<li><a href="/account.css">Account CSS</a></li>
<li><a href="/account/.css">Account dot CSS</a></li>
<li><a href="/actuator">Actuator</a></li>
<li><a href="/password-reset">Password reset</a></li>
<li><a href="/internal/reports">Internal reports</a></li>
<li><a href="/admin">Admin</a></li>
<li><a href="/.git/config">Git config</a></li>
<li><a href="/.env">Dot env</a></li>
<li><a href="/dashboard/tickets">Tickets</a></li>
<li><a href="/files/">Files</a></li>
<li><a href="/plain">Plain page</a></li>
<li><a href="/login">Login</a></li>
<li><a href="/api/users/1">User 1</a></li>
<li><a href="/api/users/2">User 2</a></li>
<li><a href="/debug/error">Debug error</a></li>
<li><a href="/search?q=alice">Search</a></li>
<li><a href="/forgot-password?username=alice">Forgot password</a></li>
<li><a href="/profile">Profile</a></li>
<li><a href="/vuln/cache">Cache demo</a></li>
</ul>"""


def page(title: str, body: str, fwd: str) -> str:
    return PAGE.format(title=html.escape(title), body=body,
                       fwd=html.escape(fwd, quote=True))


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _superset_cookie() -> str:
    payload = _b64url(json.dumps({"user_id": 1}, separators=(",", ":")).encode())
    ts = str(int(time.time()))
    sig = _b64url(hmac.new(DEFAULT_SUPERSET_KEY, f"{payload}.{ts}".encode(),
                           hashlib.sha1).digest())
    return f"{payload}.{ts}.{sig}"


class Handler(BaseHTTPRequestHandler):
    server_version = "PilotLab/1.0"
    protocol_version = "HTTP/1.1"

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

    def _html(self, status: int, title: str, body: str,
              headers: dict[str, str] | None = None):
        hdrs = {"Content-Type": "text/html; charset=utf-8"}
        hdrs.update(headers or {})
        return status, hdrs, page(title, body, self._fwd()).encode()

    def _fwd(self) -> str:
        return (self.headers.get("X-Forwarded-Host")
                or self.headers.get("Host") or "127.0.0.2")

    def _cookie(self) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                return value
        return ""

    def _user(self) -> str:
        return SESSIONS.get(self._cookie(), "")

    def _read_form(self) -> dict[str, str]:
        length = min(int(self.headers.get("Content-Length") or 0), 100_000)
        body = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}

    def _record(self, status: int, cache: str = ""):
        pass  # no state is needed for the proof; kept for parity with the old lab

    # ------------------------------------------------------------- dispatch
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_OPTIONS(self):
        self._send(204, b"", {"Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS"})

    def do_TRACE(self):
        self._send(200, f"{self.command} {self.path}\n".encode(),
                   {"Content-Type": "message/http"})

    def _dispatch(self, method: str):
        try:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            if path == "/__lab/state":
                return self._lab_state()
            if path in CACHEABLE and method == "GET":
                return self._cached_get(path)
            status, headers, body = self._origin(method, path, query)
            self._record(status)
            self._send(status, body, headers)
        except (BrokenPipeError, ConnectionResetError):
            raise
        except Exception:
            import traceback
            with open(HERE / "errors.log", "a", encoding="utf-8") as fh:
                fh.write(f"--- {method} {self.path}\n{traceback.format_exc()}\n")
            self._send(500, b"lab error\n", {"Content-Type": "text/plain"})

    # --------------------------------------------------------------- cache
    def _cached_get(self, path: str):
        key = self.path
        now = time.time()
        entry = CACHE.get(key)
        if entry and entry[0] > now:
            _, status, headers, body = entry
            headers = dict(headers)
            headers["X-Cache"] = "HIT"
            headers["Age"] = str(max(0, int(now - (entry[0] - CACHE_TTL))))
            return self._send(status, body, headers)
        status, headers, body = self._origin("GET", path, {})
        headers = dict(headers)
        headers["X-Cache"] = "MISS"
        headers["Cache-Control"] = f"public, max-age={CACHE_TTL}"
        headers["Age"] = "0"
        CACHE[key] = (now + CACHE_TTL, status, dict(headers), body)
        self._send(status, body, headers)

    # -------------------------------------------------------------- origin
    def _origin(self, method: str, path: str, query: dict[str, list[str]]):
        fwd = self._fwd()
        origin = self.headers.get("Origin", "")

        if method == "GET" and path == "/":
            return self._home(fwd)
        if method == "GET" and path == "/vuln/cache":
            return 200, {"Content-Type": "text/html; charset=utf-8"}, \
                page("Cache demo", f"<p>fwd={html.escape(fwd)}</p>", fwd).encode()
        if path == "/resources/js/tracking.js":
            return 200, {"Content-Type": "application/javascript"}, \
                b"console.log('lab tracking');\n"
        if path == "/static/app.js":
            return 200, {"Content-Type": "application/javascript"}, b"1;\n"

        # --- original 3 -------------------------------------------------
        if path == "/login":
            return self._login(method, fwd)
        if path == "/login/":
            return 200, {"Content-Type": "text/html; charset=utf-8",
                         "Set-Cookie": f"session={_superset_cookie()}; Path=/; HttpOnly"}, \
                page("Sign in", "<form method='post' action='/login'>"
                     "<input name='username'><input type='password' name='password'>"
                     "<button>Sign in</button></form>", fwd).encode()
        if path == "/logout":
            SESSIONS.pop(self._cookie(), None)
            return 302, {"Location": "/"}, b""
        if path == "/profile":
            user = self._user()
            if not user:
                return 302, {"Location": "/login"}, b""
            return self._html(200, "Profile",
                              f"<p id='email'>Current email: "
                              f"{html.escape(USERS[user]['email'])}</p>"
                              "<ul><li><a href='/profile/email'>Change email</a></li>"
                              "<li><a href='/logout'>Logout</a></li></ul>")
        if path == "/profile/email":
            user = self._user()
            if not user:
                return 302, {"Location": "/login"}, b""
            if method == "POST":
                USERS[user]["email"] = self._read_form().get("email", "")[:200]
                return self._html(200, "Email updated",
                                  f"<p>email={html.escape(USERS[user]['email'])}</p>")
            return self._html(200, "Change email", "<form method='post' "
                              "action='/profile/email'><input name='email' "
                              "value='alice@lab.test'><button>Change</button></form>")
        if path == "/forgot-password":
            if method == "POST":
                username = self._read_form().get("username", "")
                token = secrets.token_hex(10)
                RESET_TOKENS[token] = username
                link = (f"http://{self.headers.get('Host') or '127.0.0.2'}"
                        f"/reset-password?temp-forgot-password-token={token}")
                MAILBOX.append(f"to={username} link={link}\n")
                return self._html(200, "Reset sent",
                                  "<p>If the account exists, mail was sent.</p>")
            return self._html(200, "Forgot password",
                              "<form method='post' action='/forgot-password'>"
                              "<input name='username' value='alice'>"
                              "<button>Send reset</button></form>")
        if path == "/reset-password":
            token = (query.get("temp-forgot-password-token") or [""])[0]
            user = RESET_TOKENS.pop(token, "")
            if not user:
                return self._html(400, "Bad token", "<p>bad token</p>")
            return self._html(200, "Reset", "<p>token accepted (lab only)</p>")

        # --- Buffy CVEs --------------------------------------------------
        if path.startswith("/cgi-bin/"):
            if path == "/cgi-bin/":
                return 403, {"Content-Type": "text/plain"}, b"forbidden\n"
            if ".%2e" in self.path.lower() or ".." in path:
                body = b"root:x:0:0:root:/root:/bin/bash\nlab:x:1000:1000::/home/lab:/bin/sh\n"
                return 200, {"Content-Type": "text/plain"}, body
            return 404, {"Content-Type": "text/plain"}, b"not found\n"
        if path == "/struts/upload.action":
            ct = self.headers.get("Content-Type", "")
            if "X-Udjat-Struts" in ct and "3007" in ct:
                return 200, {"Content-Type": "text/html", "X-Udjat-Struts": "3007"}, \
                    b"<p>upload ok</p>"
            return 200, {"Content-Type": "text/html"}, b"<p>upload ok</p>"
        if path == "/spring/":
            if any(k.startswith("class.module.classLoader") for k in query):
                return 400, {"Content-Type": "text/html"}, b"<p>bad request</p>"
            return 200, {"Content-Type": "text/html"}, page(
                "Spring", "<p>demo</p>", fwd).encode()
        if path == "/api/v2/cmdb/system/admin":
            fwd_hdr = self.headers.get("Forwarded", "")
            if "127.0.0.1" in fwd_hdr:
                return 200, {"Content-Type": "application/json"}, \
                    b'{"results":[{"name":"admin","trusthost":["127.0.0.1"]}]}'
            return 401, {"Content-Type": "application/json"}, b"{}"
        if path.startswith("/public/plugins/alertlist"):
            if path.endswith("/plugin.json"):
                return 200, {"Content-Type": "application/json"}, \
                    b'{"id":"alertlist","info":{"version":"1.0"}}'
            if path.endswith("/VERSION"):
                return 200, {"Content-Type": "text/plain"}, b"8.2.6\n"
            return 404, {"Content-Type": "text/plain"}, b"not found\n"
        if path == ("/api/v1/configuration/users/user-roles/user-role/"
                    "rest-userrole1/web/web-bookmarks/bookmark"):
            return 403, {"Content-Type": "text/plain"}, b""
        if path == "/api/index.php/v1/config/application":
            return 200, {"Content-Type": "application/json"}, \
                b'{"data":{"type":"application","attributes":{"db_user":"lab",' \
                b'"db_pass":"synthetic-not-real"}}}'
        if path == "/php/ztp_gate.php/.js.map":
            if (self.headers.get("X-PAN-AUTHCHECK", "").strip().lower()
                    == "off"):
                body = (b"<html><title>Zero Touch Provisioning</title>"
                        b"<body>ZTP provisioning page</body></html>")
                return 200, {"Content-Type": "text/html"}, body
            return 302, {"Location": "/php/login.php"}, b""
        if path == "/owa/auth/x.js":
            if "X-AnonResource-Backend=localhost" in \
                    self.headers.get("Cookie", ""):
                return 500, {"Content-Type": "text/plain",
                             "X-CalculatedBETarget": "localhost"}, b""
            return 200, {"Content-Type": "application/javascript"}, b"1;\n"

        # --- Opencode H1 / WSTG -----------------------------------------
        if path == "/oauth/callback":
            nxt = (query.get("next") or [""])[0]
            if "udjat-crlf-confirm" in nxt:
                return 302, {"Location": "/account",
                             "Set-Cookie": "udjat-crlf-confirm=confirm-only; Path=/",
                             "X-Udjat-Crlf": "canary"}, b""
            return 302, {"Location": nxt or "/account"}, b""
        if path in ("/account", "/account.css", "/account/.css"):
            if not self._user():
                return 302, {"Location": "/login"}, b""
            hdrs = {"Content-Type": "text/html; charset=utf-8"}
            if path != "/account":
                hdrs["Cache-Control"] = "public, max-age=30"
                hdrs["X-Cache"] = "MISS"
            return 200, hdrs, page(
                "Account", "<p>ACCOUNT-SECRET-MARKER synthetic</p>", fwd).encode()
        if path == "/actuator":
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"_links": {"self": {"href": "/actuator"},
                            "env": {"href": "/actuator/env"},
                            "heapdump": {"href": "/actuator/heapdump"},
                            "mappings": {"href": "/actuator/mappings"}}}).encode()
        if path == "/actuator/env":
            return 200, {"Content-Type": "application/json"}, b'{"activeProfiles":[]}'
        if path == "/password-reset":
            if method == "POST":
                email = self._read_form().get("email", "")
                if email == "alice@lab.test":
                    msg = "<p>If the account exists, mail sent.</p>"
                else:
                    msg = "<p>No user with that email does exist.</p>"
                return self._html(200, "Reset requested", msg)
            return self._html(200, "Reset", "<form method='post' "
                              "action='/password-reset'><input name='email'>"
                              "<button>Send</button></form>")
        if path == "/internal/reports":
            if self.headers.get("X-Forwarded-For", "").strip() == "127.0.0.1":
                return self._html(200, "Internal reports",
                                  "<p>INTERNAL-REPORT synthetic</p>")
            return self._html(403, "Forbidden", "<p>forbidden</p>")
        if path == "/admin":
            if self.headers.get("X-Original-Url") == "/admin" or \
                    self.headers.get("X-Rewrite-Url") == "/admin":
                return self._html(200, "Admin", "<p>admin panel synthetic</p>")
            return self._html(403, "Forbidden", "<p>forbidden</p>")
        if path == "/.git/config":
            return 200, {"Content-Type": "text/plain"}, (
                b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
                b"[remote \"origin\"]\n\turl = https://example.invalid/lab.git\n")
        if path == "/.env":
            return 200, {"Content-Type": "text/plain"}, (
                b"DB_HOST=127.0.0.1\nDB_USER=lab\nDB_PASSWORD=synthetic\n")
        if path == "/dashboard/tickets":
            return self._html(200, "Tickets",
                              "".join(f"<p>ticket {t['id']}: {t['title']}</p>"
                                      for t in TICKETS))
        if path in ("/files", "/files/"):
            links = "".join(f"<li><a href='/files/{f}'>{f}</a></li>" for f in FILES)
            return self._html(200, "Index of /files/",
                              f"<h2>Index of /files/</h2><ul>{links}</ul>")
        if path.startswith("/files/"):
            return 404, {"Content-Type": "text/plain"}, b"not found\n"
        if path == "/plain":
            return 200, {"Content-Type": "text/html"}, b"<html><body>plain</body></html>"
        if path == "/debug/error":
            body = (b"<h1>Server Error</h1><pre>Traceback (most recent call last):\n"
                    b"  File \"app.py\", line 1, in &lt;module&gt;\n"
                    b"ZeroDivisionError: division by zero</pre>")
            return 500, {"Content-Type": "text/html"}, body
        if path == "/search":
            q = (query.get("q") or [""])[0]
            if "'" in q or '"' in q:
                return 500, {"Content-Type": "text/html"}, \
                    b"<p>XPathException: Invalid expression in XPath query</p>"
            return self._html(200, "Search", "<p>1 result for synthetic query</p>")
        if path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            if uid not in ("1", "2"):
                return 404, {"Content-Type": "application/json"}, b"{}"
            return 200, {"Content-Type": "application/json"}, \
                json.dumps({"id": int(uid), "email": f"user{uid}@lab.test",
                            "role": "user"}).encode()

        return 404, {"Content-Type": "text/html"}, b"<p>not found</p>"

    # -------------------------------------------------------------- routes
    def _home(self, fwd: str):
        body = f"<p>Multi-vulnerability pilot lab. Synthetic data only.</p>{LINKS}"
        return 200, {"Content-Type": "text/html; charset=utf-8",
                     "Vary": "User-Agent",
                     "Set-Cookie": "lab_tracker=guest; Path=/"}, \
            page("Pilot lab home", body, fwd).encode()

    def _login(self, method: str, fwd: str):
        if method == "POST":
            form = self._read_form()
            user = form.get("username", "")
            if USERS.get(user, {}).get("password") == form.get("password"):
                sid = secrets.token_hex(12)
                SESSIONS[sid] = user
                return 302, {"Location": "/profile",
                             "Set-Cookie": f"sid={sid}; Path=/; SameSite=Lax"}, b""
            if user in USERS:
                msg = b"<p>Invalid password for this account</p>"
            else:
                msg = b"<p>Unknown user</p>"
            return 200, {"Content-Type": "text/html"}, msg
        return 200, {"Content-Type": "text/html",
                     "Set-Cookie": "sid=guest; Path=/; SameSite=Lax"}, page(
            "Login", "<form method='post' action='/login'>"
            "<input name='username'><input type='password' name='password'>"
            "<button>Login</button></form><p>alice / password</p>", fwd).encode()

    # ----------------------------------------------------------- lab state
    def _lab_state(self):
        if self.client_address[0] not in ("127.0.0.1", "::1", "127.0.0.2"):
            return self._send(404, b"not found", {"Content-Type": "text/plain"})
        data = {"users": USERS, "mailbox": MAILBOX[-10:],
                "cache_keys": sorted(CACHE), "sessions": len(SESSIONS)}
        self._send(200, json.dumps(data, indent=2).encode(),
                   {"Content-Type": "application/json"})


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"lab listening on http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
