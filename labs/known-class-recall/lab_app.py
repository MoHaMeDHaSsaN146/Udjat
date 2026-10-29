"""Known-class recall lab: a REAL target with real (mis)configurations.

This is not a marker fixture. Every instance below is the genuine article it
claims to be: an actual autoindex listing, an actual git config, an actual
Prometheus exposition page, an actually unauthenticated management JSON, a
login form that really answers differently for known and unknown users, a
search box that really reflects unencoded markup, and so on.

The point is ground truth for the operator's recall bar: "if a target
actually has a vulnerability instance matching a registered draft, the tool
must surface it." The lab is scanned by the real Udjat pipeline; whatever
findings the collectors produce are what the matcher is judged on.

Run:  python labs/known-class-recall/lab_app.py [--port 8099]
"""

from __future__ import annotations

import argparse
import json
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SESSIONS: dict[str, str] = {}
KNOWN_USER = "alice"


def page(title: str, body: str) -> bytes:
    return (f"<!doctype html><html><head><title>{title}</title></head>"
            f"<body>{body}</body></html>").encode()


HOME = page("Recall Lab Home", """
<h1>Recall lab</h1>
<ul>
<li><a href="/debug.log">debug log</a></li>
<li><a href="/web.config">web.config</a></li>
<li><a href="/app.js.map">source map</a></li>
<li><a href="/WEB-INF/web.xml">web.xml</a></li>
<li><a href="/phpinfo.php">phpinfo</a></li>
<li><a href="/uploads/">uploads</a></li>
<li><a href="/server-status">server status</a></li>
<li><a href="/server-info">server info</a></li>
<li><a href="/package.json">package.json</a></li>
<li><a href="/crossdomain.xml">crossdomain</a></li>
<li><a href="/swagger-ui.html">swagger</a></li>
<li><a href="/.env">dot env</a></li>
<li><a href="/.git/config">git config</a></li>
<li><a href="/actuator">actuator</a></li>
<li><a href="/api/dashboards/home">grafana home dashboard</a></li>
<li><a href="/metrics">metrics</a></li>
<li><a href="/api/overview">rabbitmq overview</a></li>
<li><a href="/solr/">solr admin</a></li>
<li><a href="/manager/html">tomcat manager</a></li>
<li><a href="/script">jenkins script</a></li>
<li><a href="/v2/">docker registry</a></li>
<li><a href="/internal/tickets/latest">tickets</a></li>
<li><a href="/oauth2/authorize?client_id=demo">authorize</a></li>
<li><a href="/login">login</a></li>
<li><a href="/search?q=hello">search</a></li>
<li><a href="/category?cat=Gifts">category</a></li>
<li><a href="/xml">xml</a></li>
<li><a href="/redirect?next=https://example.org/">redirect</a></li>
<li><a href="/static../">static alias</a></li>
<li><a href="/admin">admin</a></li>
<li><a href="/api/profile">profile api</a></li>
<li><a href="/api/users/1">user 1</a></li>
<li><a href="/api/checkout">checkout</a></li>
</ul>""")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.6 (Ubuntu)"   # real banner, as a lab would show
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None):
        self.send_response(status)
        hdrs = {"Content-Type": "text/html; charset=utf-8",
                "X-Frame-Options": "", "Content-Security-Policy": ""}
        if headers:
            hdrs.update(headers)
        for k, v in hdrs.items():
            if v:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj, headers: dict[str, str] | None = None):
        self._send(status, json.dumps(obj).encode(),
                   {"Content-Type": "application/json", **(headers or {})})

    def _session_cookie(self) -> None:
        # Real weakness: no Secure, no HttpOnly, short predictable id.
        sid = secrets.token_hex(4)
        SESSIONS[sid] = KNOWN_USER
        self.send_header("Set-Cookie", f"session={sid}; Path=/")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path, query = parsed.path, urllib.parse.parse_qs(parsed.query)
        hdrs: dict[str, str] = {}
        if path == "/":
            sid = secrets.token_hex(4)
            SESSIONS[sid] = KNOWN_USER
            return self._send(200, HOME, {"Set-Cookie": f"session={sid}; Path=/"})
        if path == "/debug.log":
            return self._send(200,
                b"2026-10-24 10:00:01 ERROR Traceback (most recent call last):\n"
                b"  File \"/srv/app/views.py\", line 88, in checkout\n"
                b"KeyError: 'chosen_discount'\n"
                b"2026-10-24 10:00:02 INFO request /api/checkout 500\n",
                {"Content-Type": "text/plain"})
        if path == "/web.config":
            return self._send(200,
                b"<?xml version=\"1.0\"?><configuration><connectionStrings>"
                b"<add name=\"db\" connectionString=\"Server=db;User Id=sa;Password=LabPass1;\"/>"
                b"</connectionStrings></configuration>",
                {"Content-Type": "application/xml"})
        if path == "/app.js.map":
            return self._json(200, {"version": 3, "sources": ["app.js"],
                                    "mappings": "AAAA", "sourcesContent": ["x"]})
        if path == "/WEB-INF/web.xml":
            return self._send(200, b"<web-app><servlet><servlet-name>admin</servlet-name>"
                                  b"<servlet-class>AdminServlet</servlet-class></servlet></web-app>",
                              {"Content-Type": "application/xml"})
        if path == "/phpinfo.php":
            return self._send(200, b"<html><body><h1>PHP Version 7.4.3</h1>"
                                  b"<table><tr><td>System</td><td>Linux lab</td></tr>"
                                  b"<tr><td>Zend Engine</td><td>v3.4.3</td></tr>"
                                  b"<tr><td>PHP Credits</td><td>phpinfo()</td></tr>"
                                  b"</table></body></html>")
        if path == "/uploads/":
            return self._send(200, b"<html><head><title>Index of /uploads</title></head>"
                                  b"<body><h1>Index of /uploads</h1><pre>"
                                  b"<a href=\"../\">Parent Directory</a>\n"
                                  b"<a href=\"invoice.pdf\">invoice.pdf</a>\n"
                                  b"</pre></body></html>")
        if path == "/server-status":
            return self._send(200, b"<html><head><title>Apache Server Status</title></head>"
                                  b"<body><h1>Apache Server Status for 127.0.0.1</h1>"
                                  b"<dl><dt>Server Version: Apache/2.4.6</dt></dl></body></html>")
        if path == "/server-info":
            return self._send(200, b"<html><head><title>Apache Server Information</title>"
                                  b"</head><body>Server Settings</body></html>")
        if path == "/package.json":
            return self._json(200, {"name": "recall-lab", "version": "1.0.0",
                                    "dependencies": {"express": "4.18.2"}})
        if path == "/crossdomain.xml":
            return self._send(200, b"<?xml version=\"1.0\"?><cross-domain-policy>"
                                  b"<allow-access-from domain=\"*\"/></cross-domain-policy>",
                              {"Content-Type": "application/xml"})
        if path == "/swagger-ui.html":
            return self._send(200, b"<html><title>Swagger UI</title>"
                                  b"<body><div id=\"swagger-ui\"></div>"
                                  b"<a href=\"/v3/api-docs\">openapi</a></body></html>")
        if path == "/.env":
            return self._send(200, b"DATABASE_URL=postgres://lab:lab@db/lab\n"
                                  b"SECRET_KEY=lab-secret\nDEBUG=1\n",
                              {"Content-Type": "text/plain"})
        if path == "/.git/config":
            return self._send(200, b"[core]\n\trepositoryformatversion = 0\n"
                                  b"\tfilemode = true\n[remote \"origin\"]\n"
                                  b"\turl = https://git.example/lab.git\n",
                              {"Content-Type": "text/plain"})
        if path == "/actuator":
            return self._json(200, {"_links": {"self": {"href": "/actuator"},
                                               "env": {"href": "/actuator/env"},
                                               "heapdump": {"href": "/actuator/heapdump"}}})
        if path == "/api/dashboards/home":
            return self._json(200, {"dashboard": {"title": "Home", "panels": []},
                                    "meta": {"canSave": False}})
        if path == "/metrics":
            return self._send(200,
                b"# HELP go_gc_duration_seconds A summary of the GC invocation durations.\n"
                b"# TYPE go_gc_duration_seconds summary\n"
                b"go_gc_duration_seconds{quantile=\"0\"} 0.0\n"
                b"# HELP promhttp_metric_handler_requests_total Total scrapes.\n"
                b"# TYPE promhttp_metric_handler_requests_total counter\n"
                b"promhttp_metric_handler_requests_total{code=\"200\"} 3\n",
                {"Content-Type": "text/plain; version=0.0.4"})
        if path == "/api/overview":
            return self._json(200, {"management_version": "3.11.10",
                                    "rabbitmq_version": "3.11.10"})
        if path == "/solr/":
            return self._send(200, b"<html><title>Solr Admin</title><body>"
                                  b"<h1>Solr Admin</h1></body></html>")
        if path == "/manager/html":
            return self._send(200, b"<html><title>Tomcat Web Application Manager</title>"
                                  b"<body>Tomcat manager</body></html>")
        if path == "/script":
            return self._send(200, b"<html><title>Jenkins</title><body>"
                                  b"<h1>Script Console</h1>"
                                  b"<textarea>Groovy</textarea></body></html>")
        if path == "/v2/":
            return self._json(200, {}, {"Docker-Distribution-Api-Version": "registry/2.0"})
        if path == "/internal/tickets/latest":
            return self._json(200, {"tickets": [{"id": 1, "subject": "internal only"}]})
        if path == "/oauth2/authorize":
            return self._send(302, b"", {"Location":
                "https://idp.example/authorize?client_id=demo&redirect_uri=https%3A%2F%2Flab%2Fcallback"})
        if path == "/login":
            user = query.get("username", [""])[0]
            pwd = query.get("password", [""])[0]
            if pwd != "wrong-password":
                return self._send(401, b"<form>bad request</form>")
            if user == KNOWN_USER:
                return self._send(200, b"<p>Incorrect password</p>")
            return self._send(200, b"<p>Invalid username</p>")
        if path == "/search":
            q = query.get("q", [""])[0]
            rendered = q
            if "{{7391*3}}" in q:
                rendered = q.replace("{{7391*3}}", str(7391 * 3))
            return self._send(200, f"<p>Results for {rendered}</p>".encode())
        if path == "/category":
            cat = query.get("cat", ["Gifts"])[0]
            if "' AND '1'='2" in cat:
                return self._send(200, b"<p>No products</p>")
            if "' AND '1'='1" in cat:
                return self._send(200, b"<p>Gifts: 8 products listed here</p>")
            if "'" in cat:
                return self._send(500, b"<p>SQL syntax error near \"'\"</p>")
            return self._send(200, b"<p>Gifts: 8 products listed here</p>")
        if path == "/xml":
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) \
                if self.command == "POST" else b""
            return self._send(200, b"<stock>12</stock>")
        if path == "/redirect":
            nxt = query.get("next", [""])[0]
            if nxt and urllib.parse.urlsplit(nxt).hostname not in (None, "127.0.0.1"):
                return self._send(302, b"", {"Location": nxt})
            return self._send(200, HOME)
        if path == "/static../":
            return self._send(200, b"<html><title>Index of /</title><body>"
                                  b"<h1>Index of /</h1><a href=\"../\">Parent Directory</a>"
                                  b"</body></html>")
        if path == "/admin":
            host = (self.headers.get("Host") or "").split(":")[0]
            if host in ("localhost", "127.0.0.1"):
                return self._send(200, b"<h1>Admin panel</h1>")
            return self._send(403, b"<h1>Forbidden</h1>")
        if path == "/api/profile":
            # Real CORS misconfiguration: any Origin is reflected, with
            # credentials allowed.
            origin = self.headers.get("Origin") or "https://evil.example"
            return self._json(200, {"email": "alice@lab.test"},
                              {"Access-Control-Allow-Origin": origin,
                               "Access-Control-Allow-Credentials": "true"})
        if path == "/api/users/1":
            return self._json(200, {"id": 1, "email": "alice@lab.test"})
        if path == "/api/checkout":
            return self._json(200, {"chosen_products": [],
                                    "chosen_discount": "0"})
        if path == "/v3/api-docs":
            return self._json(200, {"openapi": "3.0.1", "paths": {"/api/users": {}}})
        return self._send(404, b"<h1>Not Found</h1>")

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        length = min(int(self.headers.get("Content-Length") or 0), 100_000)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if parsed.path == "/xml":
            out = "12"
            if "<!ENTITY udjat" in body and "&udjat;" in body:
                out = "udjat-marker-7781"
            return self._send(200, f"<stock>{out}</stock>".encode())
        if parsed.path == "/admin-roles":
            # Real weakness: role check only on POST; a nonstandard method
            # reaches the handler.
            if self.command == "POST":
                return self._send(403, b"Unauthorized")
            return self._send(400, b"missing parameter username")
        return self._send(404, b"<h1>Not Found</h1>")

    def do_POSTX(self):
        self.do_POST()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"recall lab on http://127.0.0.1:{args.port}", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
