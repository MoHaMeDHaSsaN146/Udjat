"""A local fixture server for the technique cards (Track C4).

Standard library only, bound to loopback.  Every route is a fixed answer: a
weak shape that carries the condition a card describes, and a hardened or
control shape that does not.  This is a lab, not a target — nothing is read
from disk, nothing is persisted, and no route is reachable from another host.

By hand::

    python3 labs/techniques/server.py --port 8787
    python3 labs/techniques/server.py --routes      # print the route map

``labs/techniques/run_lab.py`` starts it on an ephemeral port, drives the
technique runner over it and compares each promoted card with its fixture.
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import re
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DEFAULT_HOST = "127.0.0.1"


def _html(title: str) -> bytes:
    return (
        "<!doctype html><html><head><title>{0}</title></head>"
        "<body><h1>{0}</h1><p>technique lab fixture</p></body></html>"
    ).format(title).encode("utf-8")


def _html_with(title: str, extra: str = "") -> bytes:
    return (
        "<!doctype html><html><head><title>{0}</title></head>"
        "<body><h1>{0}</h1>{1}</body></html>"
    ).format(title, extra).encode("utf-8")


_STATE = {"value": 0}
_NONCE = {"value": 0}
_STATE_LOCK = threading.Lock()


HARDENED_HEADERS = (
    ("Cache-Control", "no-store"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy",
     "default-src 'self'; frame-ancestors 'none'"),
    ("Content-Type", "text/html; charset=utf-8"),
)


def _jquery_lab(patched: bool) -> bytes:
    """A page whose ``$.extend`` either pollutes Object.prototype or does not.

    The merge mirrors the jQuery bug: reading ``target['__proto__']`` returns
    ``Object.prototype`` and the deep merge writes into it.  The patched
    version skips that key, which is what 3.4.0 changed.
    """
    guard = ("      if (key === '__proto__' || key === 'constructor') "
             "continue;\n" if patched else "")
    return (
        "<!doctype html><html><head><title>jq lab</title></head><body>"
        "<p>lab</p><script>\n"
        "function isObject(v) { return v && typeof v === 'object'; }\n"
        "function extend(deep, target) {\n"
        "  for (let i = 2; i < arguments.length; i++) {\n"
        "    const source = arguments[i];\n"
        "    for (const key in source) {\n"
        f"{guard}"
        "      const value = source[key];\n"
        "      if (deep && isObject(value)) {\n"
        "        const current = target[key];\n"
        "        target[key] = extend(true, "
        "isObject(current) ? current : {}, value);\n"
        "      } else if (value !== undefined) { target[key] = value; }\n"
        "    }\n"
        "  }\n"
        "  return target;\n"
        "}\n"
        "window.$ = {extend: extend};\n"
        "</script></body></html>"
    ).encode("utf-8")


def routes() -> dict[str, tuple[int, tuple[tuple[str, str], ...], bytes]]:
    """The fixed route table: weak and control shapes side by side."""
    return {
        "/": (200, (("Content-Type", "text/html; charset=utf-8"),),
              _html("technique lab")),
        # frame-protection + security-headers: the same page, hardened or not.
        "/hardened": (200, HARDENED_HEADERS, _html("hardened page")),
        "/weak": (200, (("Content-Type", "text/html; charset=utf-8"),),
                  _html("weak page")),
        # cors-misconfig: the echo route answers only when an Origin is sent.
        "/api/cors-safe": (200, (("Content-Type", "application/json"),),
                           b'{"ok": true}'),
        # etag-inode: an Apache triple and an nginx hex digest.
        "/static/etag": (200, (("Content-Type", "text/plain"),
                               ("ETag", '"1234-567-1700000000"')),
                         b"etag fixture\n"),
        "/static/nginx": (200, (("Content-Type", "text/plain"),
                                ("ETag", '"abc123def"')),
                          b"nginx fixture\n"),
        # firebase-open-rules: an open shallow read and a denied one.
        "/db/open.json": (200, (("Content-Type", "application/json"),),
                          b'{"users": true, "orders": true}'),
        "/db/closed.json": (401, (("Content-Type", "application/json"),),
                            b'{"error": "Permission denied"}'),
        # http-methods-surface: a read-only surface and a WebDAV one.
        "/options/readonly": (200, (("Allow", "GET, HEAD, OPTIONS"),), b""),
        "/options/dav": (200, (("Allow", "GET, PUT, DELETE, OPTIONS"),
                               ("DAV", "1")), b""),
        # cookie-prefix-rules: the broken and the fixed __Host- cookie.  The
        # card is a control gap today; the routes keep its evidence reachable.
        "/cookie/host-broken": (
            200, (("Content-Type", "text/html; charset=utf-8"),
                  ("Set-Cookie", "__Host-token=abc123; Path=/; HttpOnly")),
            _html("broken prefix")),
        "/cookie/host-fixed": (
            200, (("Content-Type", "text/html; charset=utf-8"),
                  ("Set-Cookie",
                   "__Host-token=abc123; Secure; Path=/; HttpOnly")),
            _html("fixed prefix")),
        # response-header-override: the plain asset and the parameterised one.
        "/download/asset": (200, (("Content-Type", "text/plain"),
                                  ("Content-Disposition",
                                   'attachment; filename="asset.txt"')),
                            b"asset\n"),
        "/download/asset?as=text/html": (
            200, (("Content-Type", "text/html; charset=utf-8"),), b"asset\n"),
        "/download/asset?as=text%2Fhtml": (
            200, (("Content-Type", "text/html; charset=utf-8"),), b"asset\n"),
        "/download/plain?as=text%2Fhtml": (
            200, (("Content-Type", "text/plain"),), b"plain asset\n"),
        # object-existence-oracle: a known id and an invented one.
        "/object/known": (200, (("Content-Type", "application/json"),),
                          b'{"id": 1001, "owner": "a"}'),
        "/object/missing": (404, (("Content-Type", "application/json"),),
                            b'{"error": "not found"}'),
        # path-normalization-bypass: the denied path and its variant.
        "/admin": (403, (("Content-Type", "text/html; charset=utf-8"),),
                   _html("denied")),
        "/admin/..;/admin": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html("admin panel")),
        # product-specific-exploit: one product path, no reusable shape.
        "/product/known-widget": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html("widget")),
        # content_match cards: each weak shape has a clean control beside it.
        "/robots.txt": (
            200, (("Content-Type", "text/plain"),),
            b"User-agent: *\nDisallow: /admin\nDisallow: /backup\nAllow: /\n"),
        "/robots-public.txt": (
            200, (("Content-Type", "text/plain"),),
            b"User-agent: *\nDisallow: /cart\nDisallow: /shop\n"),
        "/page/comments": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html_with("comments",
                       "<!-- TODO: move staging admin password to the vault -->"
                       "<p>blog</p>")),
        "/page/clean": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html_with("clean", "<!-- layout: two columns --><p>blog</p>")),
        "/page/external-script": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html_with("external",
                       '<script src="https://cdn.example.com/app.js">'
                       "</script>")),
        "/page/sri": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html_with("sri",
                       '<script src="https://cdn.example.com/app.js" '
                       'integrity="sha384-lab" crossorigin="anonymous">'
                       "</script>")),
        "/api-docs.json": (
            200, (("Content-Type", "application/json"),),
            b'{"openapi": "3.0.0", "paths": {"/users": {"get": {}}}}'),
        "/api-docs-clean.json": (
            200, (("Content-Type", "application/json"),),
            b'{"openapi": "3.0.0", "paths": {}}'),
        "/oidc/.well-known/openid-configuration": (
            200, (("Content-Type", "application/json"),),
            b'{"issuer": "https://id.example.com", '
            b'"grant_types_supported": ["authorization_code", '
            b'"implicit"]}'),
        "/oidc/clean.json": (
            200, (("Content-Type", "application/json"),),
            b'{"issuer": "https://id.example.com", '
            b'"grant_types_supported": ["authorization_code"]}'),
        "/config/app.json": (
            200, (("Content-Type", "application/json"),),
            b'{"theme": "dark", "db_password": "lab-only-value"}'),
        "/config/public.json": (
            200, (("Content-Type", "application/json"),),
            b'{"theme": "dark", "locale": "en"}'),
        # policy cards: a published flow with and without its binding value.
        "/publish/oauth-weak": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<a href="/authorize?client_id=lab&response_type=code&'
            b'redirect_uri=%2Fcb">sign in</a>'),
        "/publish/oauth-safe": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<a href="/authorize?client_id=lab&response_type=code&'
            b'state=lab&redirect_uri=%2Fcb">sign in</a>'),
        "/sw-weak.js": (
            200, (("Content-Type", "application/javascript"),),
            b"importScripts('/a.js', 'https://cdn.example.com/b.js');\n"),
        "/sw-safe.js": (
            200, (("Content-Type", "application/javascript"),),
            b"importScripts('/a.js', '/b.js');\n"),
        "/webauthn/weak": (
            200, (("Content-Type", "application/json"),),
            b'{"rp": {"id": "other.example"}, "challenge": "lab"}'),
        "/webauthn/safe": (
            200, (("Content-Type", "application/json"),),
            b'{"rp": {"id": "127.0.0.1"}, "challenge": "lab"}'),
        # session-cookie-flags: the same login page with and without flags.
        "/session/login": (
            200, (("Content-Type", "text/html; charset=utf-8"),
                  ("Set-Cookie", "sid=lab; Path=/")),
            _html("sign in")),
        "/session/login-safe": (
            200, (("Content-Type", "text/html; charset=utf-8"),
                  ("Set-Cookie",
                   "sid=lab; Path=/; HttpOnly; Secure; SameSite=Lax")),
            _html("sign in")),
        # jQuery prototype pollution: the vulnerable merge and the patched one.
        "/jq/weak": (200, (("Content-Type", "text/html; charset=utf-8"),),
                     _jquery_lab(patched=False)),
        "/jq/safe": (200, (("Content-Type", "text/html; charset=utf-8"),),
                     _jquery_lab(patched=True)),
        # csrf-form-surface: a POST form with and without a hidden token.
        "/form/weak": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<form method="post" action="/comment">'
            b'<input name="body"></form>'),
        "/form/safe": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<form method="post" action="/comment">'
            b'<input name="body">'
            b'<input type="hidden" name="csrf" value="lab"></form>'),
        # Remaining content-match cards: one weak shape and one clean control.
        "/login/password": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<form><input type="password" name="password"></form>'),
        "/login/password-safe": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<form><input type="password" name="password" '
            b'autocomplete="new-password"></form>'),
        "/page/mixed": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<script src="http://cdn.example.com/app.js"></script>'),
        "/page/mixed-clean": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<script src="https://cdn.example.com/app.js"></script>'),
        "/static/app.css": (
            200, (("Content-Type", "text/css"),),
            b'@import "theme.css";\nbody { color: #111; }\n'),
        "/static/app-absolute.css": (
            200, (("Content-Type", "text/css"),),
            b'@import url("/theme.css");\nbody { color: #111; }\n'),
        "/page/url-secret": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<a href="/reset?token=lab">reset</a>'),
        "/page/url-clean": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            b'<a href="/search?q=lab">search</a>'),
        "/actuator/env": (
            200, (("Content-Type", "application/json"),),
            b'{"activeProfiles": ["prod"], "propertySources": '
            b'[{"name": "systemEnvironment"}]}'),
        "/actuator/clean": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html("management index")),
        "/static/nav.js": (
            200, (("Content-Type", "application/javascript"),),
            b"const id = location.hash.slice(1); fetch('/api/' + id);\n"),
        "/static/nav-safe.js": (
            200, (("Content-Type", "application/javascript"),),
            b"const id = 1; fetch('/api/' + id);\n"),
        "/lookup": (
            200, (("Content-Type", "text/plain"),), b"year=2026\n"),
        "/lookup-safe": (
            200, (("Content-Type", "text/plain"),),
            b"year=${date:yyyy}\n"),
        "/download/plain": (
            200, (("Content-Type", "text/plain"),), b"plain asset\n"),
        "/admin-hardened": (
            403, (("Content-Type", "text/html; charset=utf-8"),),
            _html("denied")),
        "/admin-hardened/..;/admin-hardened": (
            403, (("Content-Type", "text/html; charset=utf-8"),),
            _html("denied")),
        # csp-nonce-reuse, feature-flag-bypass, method cards and file reads.
        "/csp-static": (
            200, (("Content-Type", "text/html; charset=utf-8"),
                  ("Content-Security-Policy",
                   "script-src 'nonce-abc'")),
            b'<p>csp page</p><script nonce="abc">ok()</script>'),
        "/flag-clean": (
            200, (("Content-Type", "text/plain"),), b"feature disabled\n"),
        "/guarded-strict": (
            302, (("Content-Type", "text/html; charset=utf-8"),
                  ("Location", "/login")),
            _html("redirect")),
        "/method-ignore": (
            200, (("Content-Type", "text/plain"),), b"method fixture\n"),
        "/public/file.txt": (
            200, (("Content-Type", "text/plain"),), b"public file\n"),
        "/private/file.txt": (
            200, (("Content-Type", "text/plain"),), b"private file\n"),
        "/static/../public/file.txt": (
            200, (("Content-Type", "text/plain"),), b"public file\n"),
        "/static/../private/file.txt": (
            404, (("Content-Type", "text/plain"),), b"not found\n"),
        "/backup.sql": (
            200, (("Content-Type", "text/plain"),),
            b"-- MySQL dump\nCREATE TABLE users (id INT);\n"),
        "/backup.html": (
            200, (("Content-Type", "text/html; charset=utf-8"),),
            _html("backup index")),
        # Dynamic routes live in _respond, not in this table:
        #   /reflect and /reflect-safe   reflection-context (any query name)
        #   /query and /query-safe       dbms-error-identification
        #   /matrix/object/<id>          idor-numeric-neighbour
        #   /timing                      time_delay lab
        #   /state                       state_delta lab
    }


ROUTES = routes()
EXACT_PATHS = ("/download/asset?as=text/html",
               "/download/asset?as=text%2Fhtml",
               "/download/plain?as=text/html",
               "/download/plain?as=text%2Fhtml")


def _path_of(target: str) -> str:
    parts = urlsplit(target)
    path = parts.path or "/"
    return path + (f"?{parts.query}" if parts.query else "")


class Handler(BaseHTTPRequestHandler):
    server_version = "TechniqueLab/1"
    sys_version = ""

    def _send(self, status: int, headers, body: bytes,
              *, with_body: bool = True) -> None:
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if with_body and body:
            self.wfile.write(body)

    def _cors_headers(self) -> tuple[tuple[str, str], ...]:
        origin = self.headers.get("Origin")
        if not origin:
            return (("Content-Type", "application/json"),)
        return (
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", origin),
            ("Access-Control-Allow-Credentials", "true"),
        )

    def _respond(self, *, with_body: bool = True) -> None:
        target = _path_of(self.path)
        if target in EXACT_PATHS:
            row = ROUTES[target]
            self._send(row[0], row[1], row[2], with_body=with_body)
            return
        parts = urlsplit(self.path)
        path = parts.path or "/"
        if path in ("/reflect", "/reflect-safe"):
            # The card discovers the parameter name from the URL; the lab
            # answers any one query name so a fixture can use `term`.
            values = parse_qs(parts.query)
            value = next((item[0] for item in values.values() if item), "")
            shown = html.escape(value) if path == "/reflect-safe" else value
            body = ("<!doctype html><html><head><title>search</title></head>"
                    f"<body><h1>Results</h1><p>{shown}</p></body></html>")
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       body.encode("utf-8"), with_body=with_body)
            return
        if path in ("/query", "/query-safe"):
            values = parse_qs(parts.query)
            value = next((item[0] for item in values.values() if item), "")
            if path == "/query" and "'" in value:
                self._send(
                    500, (("Content-Type", "text/html; charset=utf-8"),),
                    b"You have an error in your SQL syntax; check the manual "
                    b"that corresponds to your MySQL server version near "
                    b"'...' at line 1", with_body=with_body)
                return
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       _html("search"), with_body=with_body)
            return
        if path in ("/error/verbose", "/error/safe"):
            values = parse_qs(parts.query)
            if path == "/error/verbose" and "id" in values:
                body = (
                    b"<h1>Application error</h1><pre>"
                    b"Traceback (most recent call last):\n"
                    b'  File "/srv/app/views.py", line 42, in get\n'
                    b"    row = db.execute(query)\n"
                    b"sqlite3.OperationalError: near \"'\": syntax error</pre>")
            else:
                body = _html("application error")
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       body, with_body=with_body)
            return
        if path in ("/register", "/register-safe"):
            values = parse_qs(parts.query)
            name = (values.get("username") or [""])[0]
            if path == "/register" and name == "admin":
                body = b"<p>That username is already taken. Choose another.</p>"
            elif path == "/register" and name:
                body = b"<p>That username is available.</p>"
            else:
                body = _html("create account")
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       body, with_body=with_body)
            return
        if path == "/timing":
            try:
                delay = float((parse_qs(parts.query).get("delay")
                               or ["0"])[0])
            except ValueError:
                delay = 0.0
            time.sleep(max(0.0, min(delay, 1.0)))
            self._send(200, (("Content-Type", "text/plain"),),
                       b"timing\n", with_body=with_body)
            return
        if path == "/state":
            change = (parse_qs(parts.query).get("change") or ["0"])[0] == "1"
            with _STATE_LOCK:
                if change:
                    _STATE["value"] += 1
                value = _STATE["value"]
            self._send(200, (("Content-Type", "text/plain"),),
                       f"state={value}\n".encode("utf-8"),
                       with_body=with_body)
            return
        if path == "/csp-fresh":
            with _STATE_LOCK:
                _NONCE["value"] += 1
                nonce = f"fresh{_NONCE['value']}"
            body = (f'<p>csp page</p><script nonce="{nonce}">'
                    f'ok()</script>').encode()
            self._send(
                200, (("Content-Type", "text/html; charset=utf-8"),
                      ("Content-Security-Policy",
                       f"script-src 'nonce-{nonce}'")),
                body, with_body=with_body)
            return
        if path == "/flag":
            enabled = bool(self.headers.get("X-Feature-Flag"))
            body = (b"feature enabled\n" if enabled
                    else b"feature disabled\n")
            self._send(200, (("Content-Type", "text/plain"),), body,
                       with_body=with_body)
            return
        if path == "/guarded":
            if self.command == "HEAD":
                self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                           _html("guarded page"), with_body=with_body)
            else:
                self._send(302, (("Content-Type", "text/html; charset=utf-8"),
                                 ("Location", "/login")),
                           _html("redirect"), with_body=with_body)
            return
        if path == "/method":
            overridden = bool(self.headers.get("X-HTTP-Method-Override"))
            self._send(403 if overridden else 200,
                       (("Content-Type", "text/plain"),),
                       b"method fixture\n", with_body=with_body)
            return
        if path == "/download":
            name = (parse_qs(parts.query).get("file") or [""])[0]
            if "public" in name:
                body = b"public file\n"
            elif "private" in name:
                body = b"private file\n"
            else:
                self._send(404, (("Content-Type", "text/plain"),),
                           b"not found\n", with_body=with_body)
                return
            self._send(200, (("Content-Type", "text/plain"),), body,
                       with_body=with_body)
            return
        if path in ("/lfi", "/lfi-safe"):
            name = (parse_qs(parts.query).get("file") or [""])[0]
            if path == "/lfi" and "php://filter" in name:
                body = base64.b64encode(b"<?php echo 'lab'; ?>")
                self._send(200, (("Content-Type", "text/plain"),), body,
                           with_body=with_body)
            else:
                self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                           _html("file view"), with_body=with_body)
            return
        if path.startswith("/object-all/"):
            self._send(200, (("Content-Type", "application/json"),),
                       json.dumps({"id": path.rsplit("/", 1)[-1],
                                   "ok": True}).encode("utf-8"),
                       with_body=with_body)
            return
        if path.startswith("/object/"):
            object_id = path.rsplit("/", 1)[-1]
            if object_id == "1001":
                self._send(200, (("Content-Type", "application/json"),),
                           b'{"id": 1001, "owner": "a"}',
                           with_body=with_body)
            else:
                self._send(404, (("Content-Type", "application/json"),),
                           b'{"error": "not found"}',
                           with_body=with_body)
            return
        if path == "/fetch":
            self._fetch_callback(parts, with_body=with_body)
            return
        if path == "/graphql":
            self._send(405, (("Content-Type", "application/json"),),
                       b'{"error": "POST required"}', with_body=with_body)
            return
        if path.startswith("/matrix/object/"):
            self._matrix_object(path.rsplit("/", 1)[-1], with_body=with_body)
            return
        if path == "/api/cors-echo":
            self._send(200, self._cors_headers(),
                       b'{"ok": true, "private": "account"}',
                       with_body=with_body)
            return
        if path in ("/cypher", "/cypher-safe", "/orm", "/orm-safe",
                    "/xml", "/xml-safe", "/format", "/format-safe",
                    "/ssti", "/ssti-safe", "/email", "/email-safe"):
            value = next((item[0] for item in
                          parse_qs(parts.query).values() if item), "")
            self._engine_fixture(path, value, with_body=with_body)
            return
        if path in ("/js/weak", "/js/escaped"):
            value = next((item[0] for item in
                          parse_qs(parts.query).values() if item), "")
            if path == "/js/weak":
                body = f'<p>results</p><script>var q = "{value}";</script>'
            else:
                body = f"<p>{html.escape(value)}</p>"
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       body.encode("utf-8"), with_body=with_body)
            return
        if path in ("/link/weak", "/link/safe"):
            host = (self.headers.get("Host") if path == "/link/weak"
                    else "127.0.0.1")
            body = f'<a href="http://{host}/login">sign in</a>'
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       body.encode("utf-8"), with_body=with_body)
            return
        if path in ("/sse", "/sse-plain"):
            if path == "/sse":
                self._send(200, (("Content-Type", "text/event-stream"),
                                 ("Cache-Control", "no-store")),
                           b'id: 1\ndata: {"user": "lab", "amount": 42}\n\n',
                           with_body=with_body)
            else:
                self._send(200, (("Content-Type", "text/plain"),),
                           b"no stream here\n", with_body=with_body)
            return
        if path in ("/esi", "/esi-safe"):
            value = next((item[0] for item in
                          parse_qs(parts.query).values() if item), "")
            shown = (value.replace("<!--esi-->", "") if path == "/esi"
                     else html.escape(value))
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       f"<p>{shown}</p>".encode("utf-8"),
                       with_body=with_body)
            return
        if path in ("/go", "/go-safe"):
            target = (parse_qs(parts.query).get("next") or [""])[0]
            location = target if (path == "/go" and target) else "/home"
            self._send(302, (("Content-Type", "text/html; charset=utf-8"),
                             ("Location", location)),
                       b"", with_body=with_body)
            return
        row = ROUTES.get(path)
        if row is None:
            self._send(404, (("Content-Type", "text/html; charset=utf-8"),),
                       _html("not found"), with_body=with_body)
            return
        self._send(row[0], row[1], row[2], with_body=with_body)

    def _engine_fixture(self, path: str, value: str, *,
                        with_body: bool = True) -> None:
        """One weak answer and one hardened answer per parser card."""
        page = (("Content-Type", "text/html; charset=utf-8"),)
        if path == "/cypher":
            if "'" in value:
                self._send(
                    500, page,
                    b"Neo.ClientError.Statement.SyntaxError: Invalid input",
                    with_body=with_body)
                return
        if path == "/cypher-safe":
            self._send(200, page, _html("search"), with_body=with_body)
            return
        if path == "/orm":
            if "'" in value:
                self._send(
                    500, page,
                    b"org.hibernate.hql.internal.ast.QuerySyntaxException: "
                    b"unexpected token near line 1", with_body=with_body)
                return
        if path == "/orm-safe":
            self._send(200, page, _html("search"), with_body=with_body)
            return
        if path == "/xml":
            if "<" in value:
                self._send(
                    500, page,
                    b"SAXParseException: The content of elements must "
                    b"consist of well-formed character data",
                    with_body=with_body)
                return
        if path == "/xml-safe":
            self._send(200, page,
                       f"<p>{html.escape(value)}</p>".encode("utf-8"),
                       with_body=with_body)
            return
        if path == "/format":
            if "%" in value:
                self._send(200, (("Content-Type", "text/plain"),),
                           b"id=0xdeadbeef(null)\n", with_body=with_body)
                return
        if path == "/format-safe":
            self._send(200, (("Content-Type", "text/plain"),),
                       f"id={value}\n".encode("utf-8"), with_body=with_body)
            return
        if path == "/ssti" and "{{" in value:
            match = re.search(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", value)
            if match:
                product = int(match.group(1)) * int(match.group(2))
                self._send(200, page,
                           f"<p>Result: {product}</p>".encode("utf-8"),
                           with_body=with_body)
                return
        if path == "/ssti-safe":
            self._send(200, page,
                       f"<p>Result: {html.escape(value)}</p>".encode("utf-8"),
                       with_body=with_body)
            return
        if path == "/email":
            if "\r" in value or "\n" in value:
                self._send(200, page,
                           f"<p>queued for {value}</p>".encode("utf-8"),
                           with_body=with_body)
                return
        if path == "/email-safe":
            self._send(200, page, b"<p>address rejected</p>",
                       with_body=with_body)
            return
        self._send(200, page, _html("search"), with_body=with_body)

    def _matrix_object(self, object_id: str, *,
                       with_body: bool = True) -> None:
        """One owner per object; identity b also reads 1001 (a planted IDOR)."""
        cookie = self.headers.get("Cookie") or ""
        user = ""
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                user = value
        if not user:
            self._send(401, (("Content-Type", "application/json"),),
                       b'{"error": "unauthorized"}', with_body=with_body)
            return
        owner = "a" if object_id == "1001" else "b" if object_id == "1002" else ""
        allowed = user == owner or (user == "b" and object_id == "1001")
        if not owner:
            self._send(404, (("Content-Type", "application/json"),),
                       b'{"error": "not found"}', with_body=with_body)
            return
        if not allowed:
            self._send(403, (("Content-Type", "application/json"),),
                       b'{"error": "forbidden"}', with_body=with_body)
            return
        body = json.dumps({"id": int(object_id), "owner": owner,
                           "amount": 42}).encode("utf-8")
        self._send(200, (("Content-Type", "application/json"),), body,
                   with_body=with_body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._respond()

    def do_HEAD(self) -> None:  # noqa: N802
        self._respond(with_body=False)

    def _fetch_callback(self, parts, *, with_body: bool = True) -> None:
        """Lab-only blind callback: fetch a loopback URL, never the internet."""
        target = (parse_qs(parts.query).get("url") or [""])[0]
        parsed = urlsplit(target)
        if parsed.scheme not in ("http", "https") or parsed.hostname not in (
                "127.0.0.1", "localhost"):
            # The benign control has no callback URL; answer 200 without
            # fetching so the control can pass and the probe can be compared.
            self._send(200, (("Content-Type", "text/plain"),),
                       b"ignored non-loopback callback\n", with_body=with_body)
            return
        try:
            with urllib.request.urlopen(target, timeout=2) as response:
                response.read(1024)
        except (urllib.error.URLError, OSError, ValueError):
            pass
        self._send(200, (("Content-Type", "text/plain"),),
                   b"callback attempted\n", with_body=with_body)

    def _graphql(self, *, with_body: bool = True) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            self._send(400, (("Content-Type", "application/json"),),
                       b'{"error": "invalid JSON"}', with_body=with_body)
            return
        cookie = self.headers.get("Cookie") or ""
        user = ""
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                user = value
        if not user:
            self._send(401, (("Content-Type", "application/json"),),
                       b'{"error": "unauthorized"}', with_body=with_body)
            return
        query = str(payload.get("query") or "")
        if "viewer" in query:
            node = "node-1" if user == "a" else "node-2"
            body = json.dumps({"data": {"viewer": {"id": node}}}).encode()
            self._send(200, (("Content-Type", "application/json"),), body,
                       with_body=with_body)
            return
        node_id = str((payload.get("variables") or {}).get("id") or "")
        if node_id == "node-1":
            owner = "a"
        elif node_id == "node-2":
            owner = "b"
        else:
            self._send(404, (("Content-Type", "application/json"),),
                       b'{"error": "node not found"}', with_body=with_body)
            return
        if user not in ("a", "b"):
            self._send(403, (("Content-Type", "application/json"),),
                       b'{"error": "forbidden"}', with_body=with_body)
            return
        body = json.dumps({"data": {"node": {"id": node_id,
                                              "owner": owner,
                                              "secret": "lab-secret"}}}).encode()
        self._send(200, (("Content-Type", "application/json"),), body,
                   with_body=with_body)

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path == "/graphql":
            self._graphql()
            return
        self._send(404, (("Content-Type", "text/html; charset=utf-8"),),
                   _html("not found"))

    def do_TRACE(self) -> None:  # noqa: N802
        """Echo the request like RFC 9110 TRACE, or refuse per route."""
        path = urlsplit(self.path).path
        if path == "/trace-plain":
            self._send(200, (("Content-Type", "text/html; charset=utf-8"),),
                       b"<p>trace disabled</p>")
            return
        if path == "/trace-off":
            self._send(405, (("Allow", "GET, HEAD, OPTIONS"),), b"")
            return
        lines = [f"{name}: {value}" for name, value in self.headers.items()]
        body = ("\r\n".join(lines) + "\r\n").encode("utf-8")
        self._send(200, (("Content-Type", "message/http"),), body)

    def do_OPTIONS(self) -> None:  # noqa: N802
        row = ROUTES.get(urlsplit(self.path).path or "/")
        if row is not None and "Allow" in dict(row[1]):
            self._send(row[0], row[1], row[2])
            return
        self._send(204, (("Allow", "GET, HEAD, OPTIONS"),), b"")

    def log_message(self, fmt: str, *args) -> None:
        """A lab run should not print one line per fixture request."""
        return


class LabServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start(host: str = DEFAULT_HOST, port: int = 0) -> tuple[LabServer, str]:
    """Bind, serve in a daemon thread and return ``(server, base_url)``."""
    server = LabServer((host, int(port)), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{server.server_address[1]}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Serve the technique-card lab fixtures on loopback.")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--routes", action="store_true",
                        help="print the route table and exit")
    args = parser.parse_args(argv)
    if args.routes:
        print(json.dumps({path: {"status": row[0],
                                 "headers": dict(row[1]),
                                 "length": len(row[2])}
                          for path, row in sorted(ROUTES.items())}, indent=2))
        return 0
    server, base = start(args.host, args.port)
    print(f"technique lab listening on {base}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
