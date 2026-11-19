"""Loopback-only synthetic target for Omni's non-critical detection checks.

Run on Kali:

    python labs/omni/lab_app.py --port 9401

Every route exists to exercise one read-only check from the product.  The app
does not execute scripts, contact external hosts, store credentials, or mutate
anything beyond its own in-memory test state.  Critical checks are deliberately
absent; they remain dossiers under the operator's critical-check rule.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 9401
SENTINEL = "/udjat-route-override-sentinel-9f3c1a"
OVERRIDE_HEADERS = ("X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix")
CORS_CANARY = "https://udjat-canary.invalid"

_STATE: dict[str, str] = {"cookie": "", "resets": "0"}


def _html(body: str, status: int = 200, headers: dict[str, str] | None = None):
    return status, {"Content-Type": "text/html; charset=utf-8", **(headers or {})}, body.encode("utf-8")


def _text(body: str, status: int = 200, ctype: str = "text/plain; charset=utf-8",
          headers: dict[str, str] | None = None):
    return status, {"Content-Type": ctype, **(headers or {})}, body.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx/1.24.0"
    sys_version = ""

    # ---------------------------------------------------------------- helpers
    def _send(self, result) -> None:
        status, headers, body = result
        self.send_response(status)
        sent = {"content-type", "content-length", "server", "date"}
        ctype = headers.get("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Type", ctype)
        for name, value in headers.items():
            if name.lower() in sent:
                continue
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _parts(self):
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        return parsed.path, query

    def _cookie_value(self, name: str) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            key, sep, value = part.strip().partition("=")
            if sep and key == name:
                return value
        return ""

    def _origin(self) -> str:
        return self.headers.get("Origin", "")

    def _ua(self) -> str:
        """The caller's explicit UA, not urllib's duplicate default.

        `checks._http` leaves the urllib default in ``unredirected_hdrs`` and
        also adds the caller's User-Agent in ``headers``; both reach the wire
        with different casing.  A normal app reads one of them.  The lab reads
        the last non-urllib value so the fixture exercises the check's intent;
        the duplicate-header transport defect is recorded in the matrix note.
        """
        values = self.headers.get_all("User-Agent") or []
        explicit = [v for v in values if not v.lower().startswith("python-urllib")]
        return (explicit or values or [""])[-1]

    # ---------------------------------------------------------------- verbs
    def do_OPTIONS(self):  # noqa: N802
        path, _ = self._parts()
        if path == "/lab/cors":
            origin = self._origin()
            headers = {
                "Access-Control-Allow-Origin": origin or CORS_CANARY,
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Methods": "GET, OPTIONS",
                "Access-Control-Allow-Headers": "x-udjat-canary",
            }
            return self._send((204, headers, b""))
        if path == "/":
            return self._send(_text(
                "", 200,
                headers={"Allow": "GET, POST, OPTIONS, TRACE, PUT, DELETE"}))
        return self._send(_text("", 404))

    def do_TRACE(self):  # noqa: N802
        self._send(_text("TRACE / HTTP/1.1\r\nHost: lab\r\n\r\n", 200))

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_POST(self):  # noqa: N802
        path, _ = self._parts()
        if path == "/lab/graphql":
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                payload = {}
            query = str(payload.get("query") or "")
            return self._send(self._graphql(query))
        return self._send(_text("not found", 404))

    def do_GET(self):  # noqa: N802
        path, query = self._parts()

        if path == "/__lab/health":
            return self._send(_text(json.dumps({
                "lab": "omni", "ok": True, "port": PORT,
                "routes": len(SCENARIOS),
            }), 200, "application/json"))
        if path == "/__lab/manifest":
            return self._send(_text(json.dumps(SCENARIOS, indent=2), 200,
                                    "application/json"))
        if path == "/__lab/reset":
            _STATE["cookie"] = ""
            _STATE["resets"] = str(int(_STATE["resets"]) + 1)
            return self._send(_text("reset", 200))

        if path == "/":
            return self._send(_html(
                "<!doctype html><title>Omni lab</title><h1>Omni lab</h1>"
                "<p>Read-only detection fixtures.</p>"))

        if path == "/lab/methods":
            return self._send(_html("<title>methods</title><p>method fixture</p>"))

        if path == "/lab/cors":
            origin = self._origin()
            headers = {}
            if origin in (CORS_CANARY, "null"):
                headers = {
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                }
            return self._send(_text(
                json.dumps({"ok": True, "origin": origin}), 200,
                "application/json", headers))

        if path == "/lab/headers":
            return self._send(_html(
                "<!doctype html><title>hygiene</title><p>transport</p>",
                headers={"Set-Cookie": "sid=plainvalue; Path=/lab"}))

        if path == "/lab/reflect":
            value = query.get("q", [""])[0]
            if not value:
                return self._send(_html("<title>reflect</title><p>nothing</p>"))
            return self._send(_html(
                "<html><body><h1>reflect</h1>" + value + "</body></html>"))

        if path == "/lab/reflect-json":
            value = query.get("name", [""])[0]
            payload = {"echo": value, "sink": "innerHTML"}
            return self._send(_text(json.dumps(payload), 200,
                                    "application/json; charset=utf-8"))

        if path == "/lab/redirect":
            nxt = query.get("next", [""])[0]
            if "example.org" in nxt:
                return self._send(_text(
                    "", 302, headers={"Location": "https://example.org/"}))
            return self._send(_html("<title>redirect</title><p>safe</p>"))

        if path in ("/robots.txt", "/lab/robots.txt"):
            return self._send(_text(
                "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"))

        if path == "/lab/crossdomain.xml":
            return self._send(_text(
                '<?xml version="1.0"?><cross-domain-policy>'
                '<allow-access-from domain="*" /></cross-domain-policy>',
                200, "application/xml"))

        if path == "/lab/backup":
            return self._send(_html("<title>backup</title><p>control</p>"))
        if path == "/lab/backup.bak":
            return self._send(_text("<?php echo 'backup-source'; ?>"))

        if path == "/lab/wsdl":
            return self._send(_text(
                '<?xml version="1.0"?><wsdl:definitions '
                'xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
                'targetNamespace="urn:omni"><wsdl:service name="Omni"/></wsdl:definitions>',
                200, "text/xml"))

        if path == "/lab/phpinfo.php":
            return self._send(_html(
                "<html><body><h1>PHP Version 8.2.0</h1>"
                "<p>phpinfo()</p><table><tr><td>allow_url_fopen</td>"
                "<td>On</td></tr><tr><td>Loaded Configuration File</td>"
                "<td>/etc/php.ini</td></tr></table></body></html>"))

        if path == "/lab/frame":
            return self._send(_html("<title>frame me</title><p>framable page</p>"))

        if path == "/lab/direct/page":
            return self._send(_html(
                "<title>restricted</title><p>This folder is for authorized users.</p>"
                '<a href="/lab/direct/secret.txt">file</a>'))
        if path == "/lab/direct/secret.txt":
            return self._send(_text("direct-file-secret"))

        if path == "/lab/ua":
            ua = self._ua().lower()
            if "iphone" in ua or "mobile" in ua or "tablet" in ua:
                return self._send(_html(
                    "<title>mobile</title><p>Welcome, smartphone or a tablet user.</p>"
                    f"<!-- ua={html.escape(ua[:80])} -->"))
            return self._send(_html(
                "<title>desktop</title><p>You are not a smartphone or a tablet.</p>"
                f"<!-- ua={html.escape(ua[:80])} -->"))

        if path == "/lab/cookie":
            value = query.get("name", [""])[0]
            _STATE["cookie"] = value
            return self._send(_html(
                "<title>cookie</title><p>set</p>",
                headers={"Set-Cookie": "profile=" + urllib.parse.quote(value, safe="") + "; Path=/lab"}))
        if path == "/lab/cookie/view":
            return self._send(_html(
                "<title>cookie view</title><div>" + _STATE["cookie"] + "</div>"))

        if path == "/lab/boolean":
            value = query.get("admin", ["0"])[0]
            if value == "1":
                return self._send(_html("<title>admin</title><p>unlocked</p>"))
            return self._send(_html("<title>admin</title><p>locked</p>"))

        if path == "/lab/session-url":
            sid = "sess-lab-123"
            return self._send(_text(
                "", 302,
                headers={
                    "Set-Cookie": f"PHPSESSID={sid}; Path=/lab",
                    "Location": f"/lab/session-url?PHPSESSID={sid}",
                }))

        if path == "/lab/dir":
            value = query.get("dir", [""])[0]
            if value.startswith("../") and value.rstrip("/").endswith("etc"):
                return self._send(_html(
                    "<title>etc</title><ul>"
                    '<li><a href="/passwd">passwd</a></li>'
                    '<li><a href="/shadow">shadow</a></li>'
                    '<li><a href="/group">group</a></li>'
                    '<li><a href="/hosts">hosts</a></li></ul>'))
            return self._send(_html("<title>empty</title><p>no entries</p>"))

        if path == "/lab/xpath":
            value = query.get("q", [""])[0]
            if value.endswith("'"):
                return self._send(_html(
                    "<title>error</title><p>XPathException: Invalid XPath expression</p>"))
            return self._send(_html("<title>search</title><p>ok</p>"))

        if path == "/lab/idor/2":
            return self._send(_html(
                "<title>object 2</title><p>PEER-SECRET-42</p>"))
        if path == "/lab/idor/1":
            return self._send(_html("<title>object 1</title><p>OWN-DATA</p>"))

        if path == SENTINEL:
            if any(self.headers.get(name) for name in OVERRIDE_HEADERS):
                return self._send(_html("<title>admin</title><p>override accepted</p>"))
            return self._send(_html("<title>not found</title><p>not found</p>", 404))

        if path == "/lab/header":
            return self._send(_html("<title>header</title><p>route</p>"))

        if path == "/lab/graphql":
            q = query.get("query", [""])[0]
            return self._send(self._graphql(q))

        # Explicit 404, never a soft page: the header override check needs a
        # hard sentinel 404 to distinguish a real routing flip.
        return self._send(_html("<title>404</title><p>not found</p>", 404))

    @staticmethod
    def _graphql(query: str):
        if "__schema" not in query:
            return _text(json.dumps({"data": None}), 200, "application/json")
        return _text(json.dumps({
            "data": {"__schema": {"types": [
                {"name": "Query"}, {"name": "User"}, {"name": "Order"},
            ]}}
        }), 200, "application/json")

    def log_message(self, *args):
        return


SCENARIOS = {
    "http-methods-xst": {"path": "/", "method": "OPTIONS", "expect": "confirmed"},
    "cors-live-probe": {"path": "/lab/cors", "method": "GET", "expect": "confirmed"},
    "transport-hygiene-check": {"path": "/lab/headers", "method": "GET", "expect": "confirmed"},
    "header-route-override": {"path": "/lab/header", "method": "GET", "expect": "confirmed"},
    "graphql-introspection-exposure": {"path": "/lab/graphql", "method": "POST", "expect": "confirmed"},
    "open-redirect-probe": {"path": "/lab/redirect", "method": "GET", "expect": "confirmed"},
    "disclosure-endpoint": {"path": "/lab/robots.txt", "method": "GET", "expect": "confirmed"},
    "reflected-marker": {"path": "/lab/reflect", "method": "GET", "expect": "confirmed"},
    "reflected-json-sink": {"path": "/lab/reflect-json", "method": "GET", "expect": "confirmed"},
    "direct-file-access": {"path": "/lab/direct/page", "method": "GET", "expect": "confirmed"},
    "user-agent-access": {"path": "/lab/ua", "method": "GET", "expect": "confirmed"},
    "cookie-markup-sink": {"path": "/lab/cookie", "method": "GET", "expect": "confirmed"},
    "reflected-script-xss": {"path": "/lab/reflect", "method": "GET", "expect": "confirmed"},
    "boolean-param-access": {"path": "/lab/boolean", "method": "GET", "expect": "confirmed"},
    "session-id-in-url": {"path": "/lab/session-url", "method": "GET", "expect": "confirmed"},
    "traversal-directory-list": {"path": "/lab/dir", "method": "GET", "expect": "confirmed"},
    "xpath-injection": {"path": "/lab/xpath", "method": "GET", "expect": "confirmed"},
    "idor-swap": {"path": "/lab/idor/2", "method": "GET", "expect": "confirmed"},
    "backup-file-probe": {"path": "/lab/backup", "method": "GET", "expect": "confirmed"},
    "wsdl-endpoint": {"path": "/lab/wsdl", "method": "GET", "expect": "confirmed"},
    "clickjacking-frame-protection-missing": {"path": "/lab/frame", "method": "GET", "expect": "confirmed"},
    "phpinfo-page-exposed": {"path": "/lab/phpinfo.php", "method": "GET", "expect": "confirmed"},
}


def make_server(port: int = PORT) -> ThreadingHTTPServer:
    # The runner starts and stops this process repeatedly.  On Linux
    # SO_REUSEADDR avoids a TIME_WAIT bind failure; the runner's port check
    # still refuses to share a live listener.
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((HOST, port), Handler)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()
    try:
        server = make_server(args.port)
    except OSError as exc:
        print(f"omni lab cannot bind {HOST}:{args.port}: {exc}", flush=True)
        return 2
    print(f"omni lab on http://{HOST}:{args.port}/ ({len(SCENARIOS)} scenarios)",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
