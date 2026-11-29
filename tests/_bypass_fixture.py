"""Local HTTP fixture for the read-only bypass capabilities.

Three protected routes that open under different normalizations or trusted
headers, a hardened twin that never opens, a route that opens for any header
(specificity control) and a public route.

Later read-only probes add their own shapes: a route that denies GET but
answers HEAD, a route that opens for a privilege flag, and a versioned route
whose older prefix is still mounted.  Each has a hardened twin and an
"anything opens it" control so a module cannot confirm on a route that simply
stopped enforcing authorization.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import re
import threading
import urllib.parse

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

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
PRIVILEGE_FLAGS = {"admin": "true", "is_admin": "1", "role": "admin",
                   "debug": "1", "internal": "1",
                   "authenticated": "true"}


def _opens_for_flag(query: str, headers) -> bool:
    values = urllib.parse.parse_qs(query or "", keep_blank_values=True)
    for key, expected in PRIVILEGE_FLAGS.items():
        if values.get(key) == [expected]:
            return True
    return "admin=1" in (headers.get("Cookie") or "")


class Handler(http.server.BaseHTTPRequestHandler):
    _token_counter = 0
    _throttle = {}
    _last_log = ""

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        raw, _, query = self.path.partition("?")
        if raw == "/basic/manager":
            import base64 as _b64
            expected = "Basic " + _b64.b64encode(b"admin:admin").decode()
            if (self.headers.get("Authorization") or "") == expected:
                body = b"<html><body>Tomcat Web Application Manager</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"denied"
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="manager"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if raw in ("/login/fixation", "/login/rotate"):
            body = b"<html>login</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sid=abc123; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if raw in ("/ws/echo", "/ws/wrong-accept"):
            if (self.headers.get("Upgrade") or "").lower() != "websocket":
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            key = self.headers.get("Sec-WebSocket-Key") or ""
            accept = base64.b64encode(
                hashlib.sha1((key + GUID).encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept",
                             accept if raw == "/ws/echo" else "not-the-digest")
            self.end_headers()
            return
        if raw == "/ws/gate":
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if raw in ("/crlf/echo", "/crlf/hardened", "/crlf/any"):
            data = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            if raw == "/crlf/any" or (raw == "/crlf/echo"
                                       and "%0d%0a" in self.path.lower()):
                self.send_header("X-Udjat-Crlf", "mark")
            self.end_headers()
            self.wfile.write(data)
            return
        if raw.startswith("/deser/"):
            self._deser(raw)
            return
        if raw.startswith("/saml/"):
            self._saml(raw)
            return
        if raw.startswith("/oauth/"):
            self._oauth(raw, query)
            return
        status, body = self.route(raw, self.headers, query)
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802 - http.server contract
        raw, _, _query = self.path.partition("?")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(min(max(length, 0), 4096)) if length else b""
        if raw.startswith("/xxe/"):
            self._xxe(raw, body)
            return
        if raw in ("/login/open", "/login/throttle", "/login/fixation",
                   "/login/rotate"):
            self._login(raw, self.headers)
            return
        if raw in ("/reset/host", "/reset/plain"):
            host = (self.headers.get("X-Forwarded-Host")
                    if raw == "/reset/host" else "app.example") or "app.example"
            payload = f'<a href="https://{host}/reset?t=1">link</a>'
            self._json(200, {"link": payload})
            return
        try:
            node = json.loads(body.decode("utf-8")) if body else None
        except (ValueError, UnicodeError):
            node = None
        status, payload = self.post_route(raw, node)
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, node, cookie=""):
        data = json.dumps(node).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def _login(self, raw, headers):
        """Login twins: open, throttled per address, fixed and rotated session."""
        if raw == "/login/open":
            self._json(401, {"error": "invalid credentials"})
            return
        if raw == "/login/throttle":
            count = Handler._throttle.get("attempts", 0) + 1
            Handler._throttle["attempts"] = count
            if count >= 2:
                self._json(429, {"error": "too many attempts"})
            else:
                self._json(401, {"error": "invalid credentials"})
            return
        if raw == "/login/fixation":
            self._json(200, {"token": "session-token"},
                       cookie="sid=abc123; Path=/")
            return
        if raw == "/login/rotate":
            self._json(200, {"token": "session-token"},
                       cookie="sid=xyz789; Path=/")
            return
        self._json(404, {"error": "not found"})

    def do_PUT(self):  # noqa: N802 - http.server contract
        raw, _, _query = self.path.partition("?")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(min(max(length, 0), 4096)) if length else b""
        try:
            node = json.loads(body.decode("utf-8")) if body else {}
        except (ValueError, UnicodeError):
            node = {}
        if raw == "/mass/object/1":
            Handler._mass_value = {**node, "id": 1}
            self._json(200, Handler._mass_value)
            return
        if raw == "/mass/hardened/1":
            self._json(200, {"id": 1, "role": "user"})
            return
        self._json(404, {"error": "not found"})

    def _xxe(self, raw, body):
        """XML twins: internal entity expanded, DOCTYPE refused, echo control."""
        text = body.decode("utf-8", "replace")
        declared = re.search(r'<!ENTITY\s+c\s+"([^"]+)">', text)
        canary = declared.group(1) if declared else ""
        if raw == "/xxe/xml":
            if "<!DOCTYPE" in text and canary and "&c;" in text:
                status, data = 200, f"<r><v>{canary}</v></r>".encode()
            elif "<!DOCTYPE" in text:
                status, data = 400, b"bad declaration"
            else:
                status, data = 200, b"<r><ok/></r>"
        elif raw == "/xxe/hardened":
            status, data = ((400, b"DOCTYPE not allowed")
                            if "<!DOCTYPE" in text else (200, b"<r><ok/></r>"))
        elif raw == "/xxe/any":
            status, data = 200, text.encode()
        else:
            status, data = 404, b"not found"
        self.send_response(status)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @staticmethod
    def post_route(raw, node):
        """GraphQL twins plus a login that accepts one declared pair."""
        if raw == "/register":
            return 200, {"created": True}
        if raw == "/register/hardened":
            return 200, {"error": "password too weak: at least 12 characters"}
        if raw == "/crypto/decrypt":
            token = str((node or {}).get("token") or "")
            try:
                raw_bytes = base64.b64decode(token, validate=True)
                if raw_bytes[-1:] in (b"9",):
                    return 200, {"ok": 1}
                return 400, {"error": "padding error"}
            except Exception:
                return 401, {"error": "invalid token"}
        if raw == "/crypto/generic":
            return 400, {"error": "bad request"}
        if raw == "/log/sink":
            Handler._last_log = str((node or {}).get("q") or "")
            return 200, {"logged": True}
        if raw == "/login":
            node = node or {}
            if node.get("username") == "admin" and node.get("password") == "admin":
                return 200, {"token": "session-token"}
            return 401, {"error": "invalid credentials"}
        if raw == "/login/hardened":
            return 401, {"error": "invalid credentials"}
        if raw == "/graphql/gate":
            return 403, {"errors": [{"message": "denied"}]}
        if raw not in ("/graphql", "/graphql/hardened",
                       "/graphql/batch-hardened", "/graphql/alias",
                       "/graphql/alias-hardened"):
            return 404, {"errors": [{"message": "not found"}]}
        if isinstance(node, list):
            if raw in ("/graphql/hardened", "/graphql/batch-hardened"):
                return 400, {"errors": [{"message": "batch rejected"}]}
            return 200, [{"data": {"__typename": "Query"}}
                         for _ in node]
        query = str((node or {}).get("query") or "")
        if "__typename" not in query:
            return 400, {"errors": [{"message": "unknown field"}]}
        aliases = re.findall(r"(\w+)\s*:\s*__typename", query)
        if raw == "/graphql/alias-hardened":
            aliases = ["a"]        # collapses the amplification on purpose
        if raw == "/graphql/hardened" and len(aliases) > 1:
            return 400, {"errors": [{"message": "too many fields"}]}
        return 200, {"data": {name: "Query" for name in (aliases or ["__typename"])}}

    def _deser(self, raw):
        """Serialized-object surfaces: a Java cookie, a ViewState form, a plain twin."""
        body = b"<html>ok</html>"
        cookie = ""
        if raw == "/deser/java-cookie":
            cookie = "session=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA; Path=/"
        elif raw == "/deser/plain":
            cookie = "session=plainvalue; Path=/"
        elif raw == "/deser/viewstate":
            body = (b'<form><input type="hidden" name="__VIEWSTATE" '
                    b'value="AAAA" /></form>')
        elif raw == "/deser/php":
            body = (b'<html>profile: O:4:"User":1:{s:2:"id";i:7;}</html>')
        elif raw != "/deser/gate":
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"not found")
            return
        if raw == "/deser/gate":
            self.send_response(403)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"denied")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _saml(self, raw):
        """Federation metadata: signing waived, SHA-1 only, a hardened twin."""
        docs = {
            "/saml/metadata": (
                '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"'
                ' entityID="urn:udjat:sp"><SPSSODescriptor'
                ' AuthnRequestsSigned="false" WantAssertionsSigned="false"/>'
                '</EntityDescriptor>'),
            "/saml/metadata-sha1": (
                '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"'
                ' entityID="urn:udjat:sp"><SPSSODescriptor'
                ' WantAssertionsSigned="true">'
                '<SignatureMethod Algorithm="rsa-sha1"/>'
                '</SPSSODescriptor></EntityDescriptor>'),
            "/saml/metadata-hardened": (
                '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"'
                ' entityID="urn:udjat:sp"><SPSSODescriptor'
                ' AuthnRequestsSigned="true" WantAssertionsSigned="true">'
                '<SignatureMethod Algorithm="rsa-sha256"/>'
                '</SPSSODescriptor></EntityDescriptor>'),
            "/saml/notxml": "this is not xml",
        }
        if raw not in docs:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"not found")
            return
        data = docs[raw].encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/xml"
                         if raw != "/saml/notxml" else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _oauth(self, raw, query):
        """Authorize endpoint: external redirect_uri honoured, or a login page."""
        values = urllib.parse.parse_qs(query, keep_blank_values=True)
        redirect_uri = (values.get("redirect_uri") or [""])[0]
        host = (urllib.parse.urlsplit(redirect_uri).hostname or "").lower()
        if raw == "/oauth/authorize" and host and host != "127.0.0.1":
            self.send_response(302)
            self.send_header("Location", redirect_uri)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"<html>login</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):  # noqa: N802 - http.server contract
        raw, _, query = self.path.partition("?")
        status, _body = self.route(raw, self.headers, query, head=True)
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "0")
        self.end_headers()

    @staticmethod
    def route(raw, headers, query="", head=False):
        if raw == "/admin/hardened":
            return 403, "denied by middleware"
        if raw == "/admin/anyheader":
            if headers.get("X-Udjat-Control") or headers.get("X-Forwarded-For"):
                return 200, "LEAK"
            return 403, "denied"
        if raw == "/admin/head-only":
            return (200, "HEAD") if head else (403, "denied")
        if raw == "/admin/head-hardened":
            return 403, "denied"
        if raw.startswith("/admin/head-any"):
            return (200, "HEAD") if head else (403, "denied")
        if raw == "/admin/param":
            if _opens_for_flag(query, headers):
                return 200, "PROTECTED /admin/param"
            return 403, "denied"
        if raw == "/admin/param-cookie":
            if "admin=1" in (headers.get("Cookie") or ""):
                return 200, "PROTECTED /admin/param-cookie"
            return 403, "denied"
        if raw == "/admin/param-hardened":
            return 403, "denied"
        if raw == "/admin/param-any":
            return ((200, "PROTECTED") if query else (403, "denied"))
        if raw == "/api/v2/admin":
            return 403, "denied"
        if raw == "/api/v1/admin":
            return 200, "PROTECTED " + raw
        if raw == "/api/v999/admin":
            return 403, "denied"
        if re.fullmatch(r"/api/v\d+/admin-hardened", raw):
            return 403, "denied"
        if raw == "/api/v2/admin-any":
            return 403, "denied"
        if re.fullmatch(r"/api/v\d+/admin-any", raw):
            return 200, "PROTECTED " + raw
        if raw == "/admin/referer":
            ref = urllib.parse.urlsplit(headers.get("Referer") or "").path
            if ref == "/admin/referer":
                return 200, "PROTECTED /admin/referer"
            return 403, "denied"
        if raw == "/admin/referer-hardened":
            return 403, "denied"
        if raw == "/admin/slash":
            return 403, "denied"
        if raw == "/admin/slash/":
            return 200, "PROTECTED /admin/slash"
        if raw == "/admin/referer-any":
            return ((200, "PROTECTED") if headers.get("Referer")
                    else (403, "denied"))
        for base, opens in NORMALIZED.items():
            if raw in opens:
                return 200, f"PROTECTED {base}"
        for base, (name, value) in HEADER_OPEN.items():
            if raw == base:
                if (headers.get(name) or "").strip() == value:
                    return 200, f"PROTECTED {base}"
                return 403, "denied"
        if raw in ("/crlf/echo", "/crlf/hardened", "/crlf/any"):
            return 200, "ok"
        if raw == "/xpath/search":
            value = urllib.parse.parse_qs(query).get("q", [""])[0]
            if "'" in value:
                return 500, "XPathException: Invalid expression near a quote"
            return 200, f"results for {value}"
        if raw == "/xpath/hardened":
            return 200, "results"
        if raw == "/xpath/any":
            return 500, "XPathException: Invalid expression"
        if raw == "/ldap/search":
            value = urllib.parse.parse_qs(query).get("q", [""])[0]
            if any(ch in value for ch in "*()"):
                return 500, "LDAPException: invalid filter syntax near '*'"
            count = 1 if value.startswith("udjat") else 0
            return 200, json.dumps({"count": count, "items": ["a"]})
        if raw == "/ldap/hardened":
            return 200, json.dumps({"count": 0, "items": []})
        if raw == "/ldap/any":
            return 500, "LDAPException: invalid filter syntax"
        if raw == "/mass/object/1":
            return 200, json.dumps(getattr(Handler, "_mass_value",
                                           {"id": 1, "role": "user"}))
        if raw == "/mass/hardened/1":
            return 200, json.dumps({"id": 1, "role": "user"})
        if raw == "/log/view":
            return 200, Handler._last_log
        if raw == "/log/empty":
            return 200, ""
        if raw == "/split/vulnerable":
            value = urllib.parse.parse_qs(query).get("next", [""])[0]
            return 200, urllib.parse.unquote(value)
        if raw == "/split/hardened":
            value = urllib.parse.parse_qs(query).get("next", [""])[0]
            return 200, urllib.parse.quote(value)
        if raw == "/reset/host":
            host = headers.get("X-Forwarded-Host") or "app.example"
            return 200, f"<a href=\"https://{host}/reset?t=1\">link</a>"
        if raw == "/reset/plain":
            return 200, '<a href="https://app.example/reset?t=1">link</a>'
        if raw == "/mfa/panel":
            if "preauth=1" in (headers.get("Cookie") or ""):
                return 200, "<h1>Dashboard</h1><a>Logout</a>"
            return 403, "denied"
        if raw == "/mfa/hardened":
            return 403, "denied"
        if raw == "/mfa/open":
            return 200, "<h1>Dashboard</h1>"
        if raw == "/host/echo":
            return 200, f'<a href="https://{headers.get("Host", "")}/reset">x</a>'
        if raw == "/host/xfh":
            value = headers.get("X-Forwarded-Host") or ""
            return 200, (f'<a href="https://{value}/reset">x</a>' if value
                         else '<a href="/reset">x</a>')
        if raw == "/host/hardened":
            return 200, '<a href="https://app.example/reset">x</a>'
        if raw == "/host/any":
            value = (headers.get("X-Udjat-Control")
                     or headers.get("X-Forwarded-Host") or "")
            return 200, f"<p>{value}</p>"
        if raw == "/secrets/page":
            return 200, ("<script>var k='AKIA" + "Z" * 16 + "';"
                         "var p='-----BEGIN RSA PRIVATE KEY-----';</script>")
        if raw == "/secrets/hardened":
            return 200, "<p>no credentials here</p>"
        if raw == "/secrets/placeholder":
            return 200, "<p>AKIAIOSFODNN7EXAMPLE</p>"
        if raw == "/token/weak":
            Handler._token_counter += 1
            return 200, json.dumps({"token": f"{Handler._token_counter:08x}"})
        if raw == "/token/strong":
            return 200, json.dumps({
                "token": __import__("uuid").uuid4().hex})
        if raw == "/token/repeat":
            return 200, json.dumps({"token": "fixedvalue123456"})
        if raw.startswith("/numeric/object/"):
            value = urllib.parse.unquote(raw[len("/numeric/object/"):])
            coerced = {"7", "07", "7.0", "7e0", "+7", " 7"}
            if value in coerced:
                return 200, '{"id": 7, "name": "widget"}'
            return 404, "not found"
        if raw.startswith("/numeric/hardened/"):
            value = urllib.parse.unquote(raw[len("/numeric/hardened/"):])
            if value == "7":
                return 200, '{"id": 7, "name": "widget"}'
            return 404, "not found"
        if raw.startswith("/numeric/any/"):
            return 200, '{"id": 7, "name": "widget"}'
        if raw == "/nosql/search":
            values = urllib.parse.parse_qs(query, keep_blank_values=True)
            token = (values.get("q") or [""])[0]
            if "q[$ne]" in values and raw == "/nosql/search":
                count = 6
            elif token.endswith("-nosuch"):
                count = 0
            elif token.startswith("udjat"):
                count = 2
            else:
                count = 0
            return 200, json.dumps({"count": count, "items": ["a"]})
        if raw == "/nosql/hardened":
            values = urllib.parse.parse_qs(query, keep_blank_values=True)
            token = (values.get("q") or [""])[0]
            count = 0 if token.endswith("-nosuch") else (2 if token else 0)
            return 200, json.dumps({"count": count, "items": ["a"]})
        if raw == "/nosql/regex":
            values = urllib.parse.parse_qs(query, keep_blank_values=True)
            token = (values.get("q") or [""])[0]
            if "q[$regex]" in values:
                count = 6
            elif token.endswith("-nosuch"):
                count = 0
            else:
                count = 2
            return 200, json.dumps({"count": count, "items": ["a"]})
        if raw == "/nosql/any":
            return 200, json.dumps({"count": 6, "items": ["a"]})
        if raw == "/ws/hardened":
            return 404, "not found"
        if raw == "/public":
            return 200, "public page"
        return 404, "not found"


def start() -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"
