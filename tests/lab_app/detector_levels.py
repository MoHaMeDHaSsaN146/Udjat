"""One weakness, four shapes: exact, renamed, structural, and hardened.

A detector that only fires on the exact shape its own docstring describes is a
lookup table for one lab.  This fixture serves the *same* weakness four times
so the harness can measure that difference per level:

``L1`` exact
    the canonical route, parameter and body the technique's write-up shows.
``L2`` renamed
    the same weakness under different names (another route prefix, parameter
    or header) — a detector that matches a name rather than a behaviour fails
    here.
``L3`` structural
    the same weakness carried in a different structure (a JSON envelope, a
    second ``Set-Cookie``, a decoded blob), where the *location* of the signal
    changes but the mechanics do not.
``control`` hardened
    the weakness removed.  The verdict here must stay ``negative``; a detector
    that fires anyway is not measuring the technique.

Five cases, each one an improvement the round already made in
``app/capabilities``: DBMS error identification, the PHP stream wrapper, the
XXE entity read, the cookie prefix rules, and the path-normalization bypass.

Stdlib only, loopback only, no third-party service.  The module exports
``serve()`` (a running server plus its base URL) and ``CASES`` (the profiles
the harness drives); it never imports a detector, so a test can use it for any
capability module.
"""
from __future__ import annotations

import base64
import datetime
import html
import http.server
import re
import importlib
import json
import threading
import urllib.parse
import urllib.request

PHP_SOURCE = b'<?php\necho "lab";\n// udjat detector-levels fixture\n'
PHP_BLOB = base64.b64encode(PHP_SOURCE).decode()
ASSET_PNG = b"lab-png-bytes"
ASSET_JPEG = b"lab-jpeg-bytes"
ASSET_PDF = b"%PDF-1.4 lab"

_MYSQL_ERROR = (
    "You have an error in your SQL syntax; check the manual that corresponds "
    "to your MySQL server version. Warning: mysql_fetch_assoc(): supplied "
    "argument is not a valid MySQL result resource"
)
_PG_ERROR = (
    "pg::SyntaxError: ERROR: unterminated quoted string at or near \"'1'\" "
    "LINE 1: SELECT * FROM orders WHERE code = '1'"
)
_ORACLE_ERROR = {
    "ok": False,
    "detail": "ORA-01756: quoted string not properly terminated",
    "trace": "ORA-06512: at line 4",
}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep the harness output readable
        pass

    def _send(self, status: int, body: bytes, ctype: str = "text/plain",
              headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, node, headers=None) -> None:
        self._send(status, json.dumps(node).encode(), "application/json",
                   headers)

    # -- routing ---------------------------------------------------------
    def do_GET(self):  # noqa: N802
        path, _, query = self.path.partition("?")
        lowered = query.lower()

        # 1. verbose errors -------------------------------------------------
        if path == "/l2/v2/orders":
            value = self._param(query, "code")
            if not value or value.isdigit():
                return self._json(200, {"orders": []})
            return self._send(500, _PG_ERROR.encode())
        if path in ("/l1/api/items", "/h/api/items"):
            value = self._param(query, "id")
            if not value or value.isdigit():
                return self._json(200, {"items": []})
            if path.startswith("/h/"):
                return self._json(400, {"error": "invalid id",
                                        "request_id": "req-8f21"})
            return self._send(500, _MYSQL_ERROR.encode())
        if path == "/l3/svc":
            value = self._param(query, "key")
            if not value or value.isdigit():
                return self._json(200, {"ok": True})
            return self._json(200, _ORACLE_ERROR)

        # 1b. reflected markup ---------------------------------------------
        if path in ("/l1/comment", "/l2/feedback", "/l3/render", "/h/comment"):
            name = {"l1": "q", "l2": "message", "l3": "doc",
                    "h": "q"}[path.split("/")[1]]
            value = self._param(query, name)
            if path.startswith("/h/"):
                body = f"<html><body>{html.escape(value)}</body></html>"
                return self._send(200, body.encode(), "text/html")
            if path.startswith("/l3/"):
                return self._json(200, {"html": f"<div>{value}</div>"})
            body = f"<html><body>{value}</body></html>"
            return self._send(200, body.encode(), "text/html")

        # 1c. template arithmetic -------------------------------------------
        if path in ("/l1/greet", "/l2/render", "/l3/mail", "/h/greet"):
            name = {"l1": "name", "l2": "tpl", "l3": "body",
                    "h": "name"}[path.split("/")[1]]
            value = self._param(query, name)
            if path.startswith("/h/"):
                body = f"<html><body>{value}</body></html>"
            elif path.startswith("/l1/"):
                body = re.sub(r"\{\{(\d+)\*(\d+)\}\}",
                              lambda m: str(int(m.group(1)) * int(m.group(2))),
                              f"<html><body>{value}</body></html>")
            elif path.startswith("/l2/"):
                body = re.sub(r"\$\{(\d+)\*(\d+)\}",
                              lambda m: str(int(m.group(1)) * int(m.group(2))),
                              f"<html><body>{value}</body></html>")
            else:
                body = re.sub(r"<%= (\d+)\*(\d+) %>",
                              lambda m: str(int(m.group(1)) * int(m.group(2))),
                              f"<html><body>{value}</body></html>")
            return self._send(200, body.encode(), "text/html")

        # 1f. XSLT transform -----------------------------------------------
        if path in ("/l1/xslt", "/l2/transform", "/l3/transform", "/h/xslt"):
            name = {"l1": "sheet", "l2": "template", "l3": "doc",
                    "h": "sheet"}[path.split("/")[1]]
            value = self._param(query, name)
            if path.startswith("/h/"):
                escaped = value.replace("<", "&lt;").replace(">", "&gt;")
                return self._send(200,
                                  f"<html><body>{escaped}</body></html>".encode(),
                                  "text/html")
            if "system-property" in value and "xsl:vendor" in value:
                vendor = "Saxon-HE" if path.startswith("/l2/") else "libxslt"
                if path.startswith("/l3/"):
                    return self._json(200, {"output": vendor + " 1.1"})
                return self._send(
                    200, f"<html><body>{vendor}</body></html>".encode(),
                    "text/html")
            if path.startswith("/l3/"):
                return self._json(200, {"output": "<empty/>"})
            return self._send(200, b"<html><body><empty/></body></html>",
                              "text/html")

        # 1e. XML tag injection --------------------------------------------
        if path in ("/l1/xml", "/l2/record", "/l3/envelope", "/h/xml"):
            name = {"l1": "name", "l2": "field", "l3": "doc",
                    "h": "name"}[path.split("/")[1]]
            value = self._param(query, name)
            escaped = (value.replace("<", "&lt;").replace(">", "&gt;"))
            if path.startswith("/h/"):
                return self._send(200,
                                  f"<user><name>{escaped}</name></user>".encode(),
                                  "application/xml")
            if "<" in value:
                if path.startswith("/l3/"):
                    return self._json(500, {
                        "error": "SAXParseException: The element type must be "
                                 "terminated by the matching end-tag"})
                return self._send(
                    500,
                    b"SAXParseException: The element type must be terminated "
                    b"by the matching end-tag", "text/plain")
            if path.startswith("/l3/"):
                return self._json(200, {"xml": f"<user><name>{value}</name></user>"})
            return self._send(200, f"<user><name>{value}</name></user>".encode(),
                              "application/xml")

        # 1d. configuration documents --------------------------------------
        if path == "/l1/config.json":
            return self._json(200, {"db_password": "lab-pass",
                                    "db_host": "db.internal"})
        if path == "/l2/settings.yml":
            return self._send(200, b"database:\n  password: lab-pass\n",
                              "text/yaml")
        if path == "/l3/app.properties":
            return self._send(200, b"mail.password=lab-pass\n", "text/plain")
        if path == "/l3/web.config":
            return self._send(
                200,
                b"<configuration><system.web><machineKey "
                b"validationKey=\"ABCDEF123456\"/></system.web></configuration>",
                "text/xml")
        if path == "/h/config.html":
            return self._send(200, b"<html><body>config</body></html>",
                              "text/html")

        # 2. PHP stream wrapper --------------------------------------------
        if path in ("/l1/view", "/l2/load", "/l3/tpl", "/h/view"):
            name = {"l1": "file", "l2": "template", "l3": "doc",
                    "h": "file"}[path.split("/")[1]]
            value = self._param(query, name)
            wrapped = value.startswith("php://filter")
            if path.startswith("/h/"):
                if wrapped:
                    return self._json(400, {"error": "invalid stream"})
                return self._send(200, b"<html><body>view</body></html>",
                                  "text/html")
            if not wrapped:
                return self._send(200, b"<html><body>view</body></html>",
                                  "text/html")
            if path == "/l3/tpl":
                # structural: the source sits inside a JSON document
                return self._json(200, {"doc": {"name": value,
                                                "content": PHP_BLOB}})
            if path == "/l2/load":
                # renamed: same blob, another parameter name and route
                return self._send(200, PHP_BLOB.encode())
            return self._send(200, PHP_BLOB.encode())

        # 2b. response-header override --------------------------------------
        if path in ("/l1/asset.png", "/l2/download/report.pdf",
                    "/l3/img/photo.jpg", "/h/asset.png"):
            names = {chunk.partition("=")[0] for chunk in query.split("&")}
            base_headers = [("Cache-Control", "public, max-age=60")]
            if path.startswith("/h/"):
                return self._send(200, ASSET_PNG, "image/png", base_headers)
            if path.startswith("/l1/") and "response-content-type" in names:
                return self._send(200, ASSET_PNG,
                                  self._param(query, "response-content-type"))
            if path.startswith("/l2/") and "response-content-disposition" in names:
                return self._send(200, ASSET_PDF, "application/pdf",
                                  [("Content-Disposition",
                                    self._param(query,
                                                "response-content-disposition"))])
            if path.startswith("/l3/") and "response-cache-control" in names:
                return self._send(200, ASSET_JPEG, "image/jpeg",
                                  [("Cache-Control",
                                    self._param(query,
                                                "response-cache-control"))])
            ctype = "application/pdf" if path.startswith("/l2/") else "image/png"
            body = ASSET_PDF if path.startswith("/l2/") else ASSET_PNG
            return self._send(200, body, ctype, base_headers)

        # 3. cookie prefix rules -------------------------------------------
        if path in ("/l1/", "/l2/", "/l3/", "/h/"):
            level = path.split("/")[1]
            if level == "l1":
                cookies = [("Set-Cookie", "__Host-sid=abc123; Path=/; "
                                         "HttpOnly")]
            elif level == "l2":
                cookies = [("Set-Cookie", "__Secure-token=abc123; "
                                         "HttpOnly")]
            elif level == "l3":
                # structural: two Set-Cookie headers, the rule-breaking one
                # second, so a response dict that keeps one value loses it.
                cookies = [("Set-Cookie", "sid=plain; Path=/"),
                           ("Set-Cookie", "__Host-csrf=abc123; Path=/app; "
                                          "Domain=lab.test")]
            else:
                cookies = [("Set-Cookie", "__Host-sid=abc123; Secure; "
                                         "Path=/; HttpOnly")]
            return self._send(200, b"<html><body>ok</body></html>",
                              "text/html", cookies)

        # 4. path normalization --------------------------------------------
        protected = {"/l1/admin": "admin", "/l3/staff/area": "staff",
                     "/h/admin": "admin"}
        if path.startswith("/l2/internal/report"):
            if "..;/" in self.path:
                return self._send(200, b"internal report body; id=90210")
            return self._send(403, b"forbidden")
        if path.startswith("/l1/admin") or path.startswith("/l3/staff/area") \
                or path.startswith("/h/admin"):
            if "..;/" in self.path and not path.startswith("/h/"):
                label = protected.get(path) or protected.get(
                    path.split("/..;/")[0], "dashboard")
                return self._send(200, f"{label} console body; id=90210"
                                  .encode())
            return self._send(403, b"forbidden")

        if self._extra(path, query):
            return

        self._send(404, b"not found")

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        raw = body.decode("utf-8", "replace")
        path = self.path.split("?")[0]

        # 5. XML entity expansion ------------------------------------------
        if path in ("/l1/soap", "/l2/import", "/l3/feed", "/h/soap"):
            if path.startswith("/h/"):
                return self._json(415, {"error": "only whitelisted fields"})
            if "php://filter" in raw:
                # The wrapper entity expands to the encoded script itself, so
                # the response carries the blob and nothing else is read.
                if path == "/l3/feed":
                    return self._json(200, {"result": {"value": PHP_BLOB}})
                return self._send(200, PHP_BLOB.encode())
            expanded = _entity_value(raw, "c")
            if expanded:
                if path == "/l3/feed":
                    return self._json(200, {"result": {"value": expanded}})
                return self._send(200, f"<r><v>{expanded}</v></r>".encode(),
                                  "application/xml")
            return self._send(200, b"<ok/>", "application/xml")

        if self._extra(path, query):
            return

        self._send(404, b"not found")

    # -- extras: SRI, text interpolation, a robots file under a prefix -----
    def _extra(self, path: str, query: str) -> bool:
        """Serve the three shapes the 2026-11-28 extensions add; True if sent."""
        def done(*args) -> bool:
            self._send(*args)
            return True

        if path == "/sri/preload":
            body = ('<html><link rel="preload" as="script" '
                    'href="https://cdn.test/app.js"></html>')
            return done(200, body.encode(), "text/html")
        if path == "/sri/modulepreload":
            body = ('<html><link rel="modulepreload" '
                    'href="https://cdn.test/mod.js"></html>')
            return done(200, body.encode(), "text/html")
        if path == "/sri/preload-hashed":
            body = ('<html><link rel="preload" as="script" '
                    'integrity="sha384-abc" crossorigin '
                    'href="https://cdn.test/app.js"></html>')
            return done(200, body.encode(), "text/html")
        if path == "/sri/preload-style":
            body = ('<html><link rel="preload" as="style" '
                    'href="https://cdn.test/theme.css"></html>')
            return done(200, body.encode(), "text/html")
        if path == "/sri/local":
            body = '<html><link rel="preload" as="script" href="/app.js"></html>'
            return done(200, body.encode(), "text/html")
        if path.startswith("/interp/second"):
            name = self._param(query, "name")
            q = self._param(query, "q")
            if name == "${date:yyyy}":
                body = "year: " + str(datetime.datetime.now().year)
            else:
                body = f"echo: {q}{name}"
            return done(200, body.encode(), "text/plain")
        if path == "/interp/echo":
            body = "echo: " + self._param(query, "q") \
                + self._param(query, "name")
            return done(200, body.encode(), "text/plain")
        if path == "/oauth/start":
            return done(200, (b'<html><a href="/auth/authorize?response_type=code'
                              b'&client_id=demo">sign in</a></html>'),
                        "text/html")
        if path == "/oauth/form":
            return done(200, (b'<html><form action="/auth/authorize?response_type=code'
                              b'&client_id=demo"><button>go</button></form></html>'),
                        "text/html")
        if path == "/oauth/implicit":
            return done(200, (b'<html><a href="/auth/authorize?response_type=token'
                              b'&client_id=demo&state=abc">sign in</a></html>'),
                        "text/html")
        if path == "/oauth/bound":
            return done(200, (b'<html><a href="/auth/authorize?response_type=code'
                              b'&client_id=demo&state=abc&code_challenge=xyz'
                              b'&redirect_uri=https://app.example/cb">'
                              b'sign in</a></html>'), "text/html")
        if path == "/sse/open":
            return done(200, b'<html><script>new EventSource("/sse/events")'
                              b'</script></html>', "text/html")
        if path == "/sse/link":
            return done(200, b'<html><link rel="alternate" '
                              b'type="text/event-stream" href="/sse/events">'
                              b'</html>', "text/html")
        if path == "/sse/events":
            return done(200, b'data: {"user": "demo"}\n\n',
                        "text/event-stream")
        if path == "/sse/closed":
            return done(200, b'<html><script>new EventSource("/sse/denied")'
                              b'</script></html>', "text/html")
        if path == "/sse/denied":
            return done(403, b"forbidden", "text/plain")
        if path == "/sub/robots.txt":
            return done(
                200, b"User-agent: *\nDisallow: /internal\n", "text/plain")
        if path == "/sub/public/robots.txt":
            return done(
                200, b"User-agent: *\nDisallow: /shop\n", "text/plain")
        return False

    @staticmethod
    def _param(query: str, name: str) -> str:
        """The decoded value of ``name`` — a client percent-encodes a wrapper."""
        for chunk in query.split("&"):
            key, _, value = chunk.partition("=")
            if urllib.parse.unquote_plus(key) == name:
                return urllib.parse.unquote_plus(value)
        return ""


def _entity_value(raw: str, name: str) -> str:
    """The text of ``<!ENTITY name "value">`` when the declaration is present."""
    marker = f'<!ENTITY {name} "'
    start = raw.find(marker)
    if start < 0:
        return ""
    start += len(marker)
    end = raw.find('"', start)
    return raw[start:end] if end > start else ""


def serve() -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


# One row per case.  ``levels`` maps a level name to the URL suffix and the
# profile the detector needs; ``expect`` is the verdict each level must reach.
CASES = (
    {
        "id": "verbose_error_probe",
        "module": "verbose_error_probe",
        "levels": {
            "L1": {"profile": {"routes": {"verbose_error": "/l1/api/items"},
                               "fields": {"param": "id"}}},
            "L2": {"profile": {"routes": {"verbose_error": "/l2/v2/orders"},
                               "fields": {"param": "code"}}},
            "L3": {"profile": {"routes": {"verbose_error": "/l3/svc"},
                               "fields": {"param": "key"}}},
            "control": {"profile": {"routes": {"verbose_error":
                                               "/h/api/items"},
                                    "fields": {"param": "id"}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed", "L3": "confirmed",
                   "control": "negative"},
    },
    {
        "id": "lfi_wrapper_probe",
        "module": "lfi_wrapper_probe",
        "levels": {
            "L1": {"url": "/l1/view",
                   "profile": {"settings": {"file_params": ["file"]}}},
            "L2": {"url": "/l2/load",
                   "profile": {"settings": {"file_params": ["template"]}}},
            "L3": {"url": "/l3/tpl",
                   "profile": {"settings": {"file_params": ["doc"]}}},
            "control": {"url": "/h/view",
                        "profile": {"settings": {"file_params": ["file"]}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed", "L3": "confirmed",
                   "control": "negative"},
    },
    {
        "id": "xxe_entity_probe",
        "module": "xxe_entity_probe",
        "levels": {
            "L1": {"profile": {"routes": {"xxe": "/l1/soap"}}},
            "L2": {"profile": {"routes": {"xxe": "/l2/import"}}},
            "L3": {"profile": {"routes": {"xxe": "/l3/feed"}}},
            "control": {"profile": {"routes": {"xxe": "/h/soap"}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed", "L3": "confirmed",
                   "control": "negative"},
    },
    {
        "id": "cookie_prefix_probe",
        "module": "cookie_prefix_probe",
        "levels": {
            "L1": {"url": "/l1/", "profile": {}},
            "L2": {"url": "/l2/", "profile": {}},
            "L3": {"url": "/l3/", "profile": {}},
            "control": {"url": "/h/", "profile": {}},
        },
        "expect": {"L1": "candidate", "L2": "candidate", "L3": "candidate",
                   "control": "negative"},
    },
    {
        "id": "response_header_override_probe",
        "module": "response_header_override_probe",
        "levels": {
            "L1": {"profile": {"routes": {"header_override":
                                          "/l1/asset.png"}}},
            "L2": {"profile": {"routes": {"header_override":
                                          "/l2/download/report.pdf"}}},
            "L3": {"profile": {"routes": {"header_override":
                                          "/l3/img/photo.jpg"}}},
            "control": {"profile": {"routes": {"header_override":
                                               "/h/asset.png"}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed", "L3": "candidate",
                   "control": "negative"},
    },
    {
        "id": "path_normalization_bypass",
        "module": "path_normalization_bypass",
        "levels": {
            "L1": {"profile": {"routes": {"path_bypass": "/l1/admin"}}},
            "L2": {"profile": {"routes": {"path_bypass":
                                          "/l2/internal/report"}}},
            "L3": {"profile": {"routes": {"path_bypass": "/l3/staff/area"}}},
            "control": {"profile": {"routes": {"path_bypass": "/h/admin"}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed", "L3": "confirmed",
                   "control": "negative"},
    },
    {
        "id": "xslt_injection_probe",
        "module": "xslt_injection_probe",
        "levels": {
            "L1": {"profile": {"routes": {"xslt": {
                "path": "/l1/xslt", "param": "sheet"}}}},
            "L2": {"profile": {"routes": {"xslt": {
                "path": "/l2/transform", "param": "template"}}}},
            "L3": {"profile": {"routes": {"xslt": {
                "path": "/l3/transform", "param": "doc"}}}},
            "control": {"profile": {"routes": {"xslt": {
                "path": "/h/xslt", "param": "sheet"}}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed",
                   "L3": "confirmed", "control": "negative"},
    },
    {
        "id": "xml_tag_injection_probe",
        "module": "xml_tag_injection_probe",
        "levels": {
            "L1": {"profile": {"routes": {"xml": {
                "path": "/l1/xml", "param": "name"}}}},
            "L2": {"profile": {"routes": {"xml": {
                "path": "/l2/record", "param": "field"}}}},
            "L3": {"profile": {"routes": {"xml": {
                "path": "/l3/envelope", "param": "doc"}}}},
            "control": {"profile": {"routes": {"xml": {
                "path": "/h/xml", "param": "name"}}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed",
                   "L3": "confirmed", "control": "negative"},
    },
    {
        "id": "reflection_probe",
        "module": "reflection_probe",
        "levels": {
            "L1": {"profile": {"routes": {"reflection": {
                "path": "/l1/comment", "param": "q"}}}},
            "L2": {"profile": {"routes": {"reflection": {
                "path": "/l2/feedback", "param": "message"}}}},
            "L3": {"profile": {"routes": {"reflection": {
                "path": "/l3/render", "param": "doc"}}}},
            "control": {"profile": {"routes": {"reflection": {
                "path": "/h/comment", "param": "q"}}}},
        },
        "expect": {"L1": "candidate", "L2": "candidate",
                   "L3": "candidate", "control": "negative"},
    },
    {
        "id": "ssti_probe",
        "module": "ssti_probe",
        "levels": {
            "L1": {"profile": {"routes": {"ssti": {
                "path": "/l1/greet", "param": "name"}}}},
            "L2": {"profile": {"routes": {"ssti": {
                "path": "/l2/render", "param": "tpl"}}}},
            "L3": {"profile": {"routes": {"ssti": {
                "path": "/l3/mail", "param": "body"}}}},
            "control": {"profile": {"routes": {"ssti": {
                "path": "/h/greet", "param": "name"}}}},
        },
        "expect": {"L1": "candidate", "L2": "candidate",
                   "L3": "candidate", "control": "negative"},
    },
    {
        "id": "config_disclosure_probe",
        "module": "config_disclosure_probe",
        "levels": {
            "L1": {"profile": {"routes": {"config": "/l1/config.json"}}},
            "L2": {"profile": {"routes": {"config": "/l2/settings.yml"}}},
            "L3": {"profile": {"routes": {"config": "/l3/web.config"}}},
            "control": {"profile": {"routes": {"config": "/h/config.html"}}},
        },
        "expect": {"L1": "confirmed", "L2": "confirmed",
                   "L3": "confirmed", "control": "negative"},
    },
    {
        "id": "sri_probe",
        "module": "sri_probe",
        "levels": {
            "L1": {"url": "/sri/preload"},
            "L2": {"url": "/sri/modulepreload"},
            "L3": {"url": "/sri/preload-style"},
            "control": {"url": "/sri/local"},
        },
        "expect": {"L1": "candidate", "L2": "candidate",
                   "L3": "candidate", "control": "negative"},
    },
    {
        "id": "text_interpolation_probe",
        "module": "text_interpolation_probe",
        "levels": {
            "L1": {"url": "/interp/second?q=x&name=y"},
            "L2": {"url": "/interp/second-renamed?q=x&name=y"},
            "L3": {"url": "/interp/second?name=y&q=x"},
            "control": {"url": "/interp/echo?q=x&name=y"},
        },
        "expect": {"L1": "candidate", "L2": "candidate",
                   "L3": "candidate", "control": "negative"},
    },
    {
        "id": "sse_stream_probe",
        "module": "sse_stream_probe",
        "levels": {
            "L1": {"url": "/sse/open"},
            "L2": {"url": "/sse/link"},
            "L3": {"url": "/sse/closed"},
            "control": {"url": "/sse/denied"},
        },
        "expect": {"L1": "candidate", "L2": "candidate",
                   "L3": "negative", "control": "negative"},
    },
    {
        "id": "oauth_state_probe",
        "module": "oauth_state_probe",
        "levels": {
            "L1": {"url": "/oauth/start"},
            "L2": {"url": "/oauth/form"},
            "L3": {"url": "/oauth/implicit"},
            "control": {"url": "/oauth/bound"},
        },
        "expect": {"L1": "candidate", "L2": "candidate",
                   "L3": "candidate", "control": "negative"},
    },
    {
        "id": "robots_disclosure_probe",
        "module": "robots_disclosure_probe",
        "levels": {
            "L1": {"profile": {"settings": {
                "robots_path": "/sub/robots.txt"}}},
            "L2": {"url": "/sub", "profile": {"settings": {
                "robots_path": "sub/robots.txt"}}},
            "L3": {"url": "/deep/page", "profile": {"settings": {
                "robots_path": "/sub/robots.txt"}}},
            "control": {"profile": {"settings": {
                "robots_path": "/sub/public/robots.txt"}}},
        },
        "expect": {"L1": "candidate", "L2": "candidate",
                   "L3": "candidate", "control": "negative"},
    },
)

LEVELS = ("L1", "L2", "L3", "control")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep the 3xx answer.

    ``urlopen`` follows a redirect and the ``Location`` header is gone by the
    time the caller sees the response, so a detector whose whole verdict is
    that header can only ever answer "candidate". The harness therefore hands
    every module an opener that stops at the first hop, exactly like the
    product's own transport (``scope.urlopen(follow_redirects=False)``).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect).open


def run_level(module_name: str, base_url: str, entry: dict,
              opener=None) -> dict:
    """Run one capability module against one level and return its verdict."""
    try:
        module = importlib.import_module(f"app.capabilities.{module_name}")
        from app.capabilities.base import Context
    except ImportError as exc:
        # A module added after the commit under test is genuinely absent; the
        # before/after table says so instead of pretending it ran.
        return {"verdict": f"absent", "evidence": str(exc), "requests": 0}
    context = Context(base_url.rstrip("/") + entry.get("url", ""),
                      profile=entry.get("profile") or {},
                      opener=opener or NO_REDIRECT_OPENER)
    try:
        results = module.run(context)
    except Exception as exc:  # a crash is a verdict, not a skip
        return {"verdict": f"error:{type(exc).__name__}",
                "evidence": str(exc), "requests": context.requests}
    first = results[0] if results else None
    return {
        "verdict": getattr(first, "verdict", "missing"),
        "evidence": getattr(first, "evidence", ""),
        "requests": context.requests,
    }


def run_all(base_url: str, only: tuple[str, ...] = (), cases=None,
            opener=None) -> list[dict]:
    """Every case × level.  ``only`` filters by case id, ``cases`` overrides
    the built-in set (a case file may declare fewer than four levels)."""
    rows: list[dict] = []
    for case in (cases if cases is not None else CASES):
        if only and case["id"] not in only:
            continue
        for level in LEVELS:
            entry = case["levels"].get(level)
            if entry is None:
                continue
            got = run_level(case["module"], base_url, entry, opener=opener)
            want = case["expect"].get(level, got["verdict"])
            rows.append({
                "id": case["id"],
                "module": case["module"],
                "level": level,
                "expected": want,
                "verdict": got["verdict"],
                "ok": got["verdict"] == want,
                "requests": got["requests"],
                "evidence": got["evidence"],
            })
    return rows


__all__ = ["serve", "CASES", "LEVELS", "run_level", "run_all",
           "PHP_SOURCE", "PHP_BLOB"]
