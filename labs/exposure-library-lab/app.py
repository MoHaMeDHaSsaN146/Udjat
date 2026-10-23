"""Exposure-library lab: one stdlib server, one labelled route per draft class.

This fixture exists to measure whether the matcher can reach the drafts that
were ingested from the HackerOne write-up batches (playbooks_drafts/*.yaml),
not to reproduce a product. Every route is linked from ``/`` so the crawler can
discover it, and every response is synthetic.

Run:  python labs/exposure-library-lab/app.py
Bind: LAB_HOST (default 0.0.0.0), LAB_PORT (default 80)

No outbound traffic. No state-changing behaviour beyond in-memory lab state.
"""

from __future__ import annotations

import html
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("LAB_HOST", "0.0.0.0")
PORT = int(os.environ.get("LAB_PORT", "80"))

PAGE = """<!doctype html><html><head><title>{title}</title></head>
<body><h1>{title}</h1>{body}</body></html>"""

# (path, label) — every route is linked so the crawler reaches it.
ROUTES = [
    ("/server-status", "Apache server status"),
    ("/server-info", "Apache server info"),
    ("/Dockerfile", "Dockerfile"),
    ("/package.json", "Node package manifest"),
    ("/phpinfo.php", "phpinfo"),
    ("/metrics", "Prometheus metrics"),
    ("/web.config", "IIS web.config"),
    ("/WEB-INF/web.xml", "Java web descriptor"),
    ("/.git/config", "Git config"),
    ("/.env", "Dot env"),
    ("/.DS_Store", "Finder metadata"),
    ("/.svn/wc.db", "Subversion wc.db"),
    ("/app.js.map", "JavaScript source map"),
    ("/crossdomain.xml", "Crossdomain policy"),
    ("/robots.txt", "Robots"),
    ("/v2/", "Docker registry v2"),
    ("/manager/html", "Tomcat manager"),
    ("/script", "Jenkins script console"),
    ("/debug/pprof/", "Go pprof"),
    ("/actuator", "Spring actuator"),
    ("/swagger-ui.html", "Swagger UI"),
    ("/api/dashboards/home", "Grafana home dashboard"),
    ("/solr/", "Solr admin"),
    ("/api/overview", "RabbitMQ overview"),
    ("/debug.log", "Debug log"),
    ("/uploads/", "Uploads directory"),
    ("/assets/", "Assets directory"),
    ("/admin-roles", "Admin roles API"),
    ("/internal/tickets/latest", "Internal tickets"),
    ("/oauth2/authorize", "OAuth authorize"),
    ("/api/user", "User JSON API"),
    ("/biz/admin", "Internal admin"),
    ("/account/settings/.css", "Account settings (css path)"),
    ("/dashboard", "Dashboard"),
    ("/home", "Home"),
    ("/plain", "Plain page"),
    ("/login", "Login"),
    ("/forgot-password", "Forgot password"),
    ("/api/users/1", "User 1"),
    ("/api/items", "Items"),
    ("/search", "Search"),
    ("/about", "About"),
]

LINKS = "<ul>" + "".join(
    f'<li><a href="{path}">{html.escape(label)}</a></li>'
    for path, label in ROUTES) + "</ul>"


def page(title: str, body: str) -> bytes:
    return PAGE.format(title=html.escape(title), body=body).encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "ExposureLab/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body=b"", headers=None):
        headers = dict(headers or {})
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def _dispatch(self, method):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        try:
            status, headers, body = self._origin(method, path, parsed.query)
        except (BrokenPipeError, ConnectionResetError):
            raise
        self._send(status, body, headers)

    # --------------------------------------------------------------- routes
    def _origin(self, method, path, query):
        html_ok = {"Content-Type": "text/html; charset=utf-8"}
        if path == "/":
            return 200, html_ok, page("Exposure lab", LINKS)

        # ---- path-anchored exposure classes ------------------------------
        if path == "/server-status":
            return 200, html_ok, page(
                "Apache Server Status for lab",
                "<table><tr><td>Server Version: Apache/2.4.58</td></tr>"
                "<tr><td>Total accesses: 12</td></tr></table>")
        if path == "/server-info":
            return 200, html_ok, page(
                "Apache Server Information",
                "<dl><dt>Server Settings</dt><dd>DocumentRoot /var/www</dd>"
                "<dt>Module Name: core</dt></dl>")
        if path == "/Dockerfile":
            return 200, {"Content-Type": "text/plain"}, (
                b"FROM python:3.14-slim\nWORKDIR /app\nCOPY . /app\n"
                b"RUN pip install -r requirements.txt\nEXPOSE 8000\n"
                b"CMD [\"python\", \"app.py\"]\n")
        if path == "/package.json":
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"name": "exposure-lab", "version": "1.0.0",
                 "dependencies": {"express": "^4.19.0"}}).encode()
        if path == "/phpinfo.php":
            return 200, html_ok, page(
                "phpinfo()",
                "<h2>PHP Version 8.2.18</h2><table>"
                "<tr><td>System</td><td>Linux lab</td></tr>"
                "<tr><td>Loaded Configuration File</td><td>/etc/php.ini</td></tr>"
                "</table>")
        if path == "/metrics":
            return 200, {"Content-Type": "text/plain; version=0.0.4"}, (
                b"# HELP lab_requests_total Synthetic counter\n"
                b"# TYPE lab_requests_total counter\n"
                b"lab_requests_total 3\n")
        if path == "/web.config":
            return 200, {"Content-Type": "application/xml"}, (
                b"<?xml version=\"1.0\"?><configuration><system.webServer>"
                b"<handlers><add name=\"lab\" path=\"*\" verb=\"*\" "
                b"type=\"Lab.Handler\"/></handlers></system.webServer>"
                b"</configuration>\n")
        if path == "/WEB-INF/web.xml":
            return 200, {"Content-Type": "application/xml"}, (
                b"<?xml version=\"1.0\"?><web-app><servlet>"
                b"<servlet-name>lab</servlet-name>"
                b"<servlet-class>lab.Servlet</servlet-class></servlet>"
                b"</web-app>\n")
        if path == "/.git/config":
            return 200, {"Content-Type": "text/plain"}, (
                b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
                b"[remote \"origin\"]\n\turl = https://example.test/repo.git\n")
        if path == "/.env":
            return 200, {"Content-Type": "text/plain"}, (
                b"APP_ENV=lab\nAPP_KEY=synthetic-not-a-real-key\n"
                b"DB_PASSWORD=synthetic\n")
        if path == "/.DS_Store":
            return 200, {"Content-Type": "application/octet-stream"}, (
                b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00" + b"\x00" * 32)
        if path == "/.svn/wc.db":
            return 200, {"Content-Type": "application/octet-stream"}, (
                b"SQLite format 3\x00" + b"\x00" * 48)
        if path == "/app.js.map":
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"version": 3, "sources": ["app.ts"], "mappings": "AAAA"}).encode()
        if path == "/crossdomain.xml":
            return 200, {"Content-Type": "application/xml"}, (
                b"<?xml version=\"1.0\"?><cross-domain-policy>"
                b"<allow-access-from domain=\"*\"/></cross-domain-policy>\n")
        if path == "/robots.txt":
            return 200, {"Content-Type": "text/plain"}, (
                b"User-agent: *\nDisallow: /backup/\nDisallow: /admin/\n"
                b"Disallow: /tmp/\n")
        if path == "/v2/":
            return 200, {"Content-Type": "application/json",
                         "Docker-Distribution-Api-Version": "registry/2.0"}, b"{}"
        if path == "/manager/html":
            return 200, html_ok, page(
                "Tomcat Web Application Manager",
                "<p>Manager</p><table><tr><td>Applications</td>"
                "<td>/docs</td></tr></table>")
        if path == "/script":
            return 200, html_ok, page(
                "Jenkins", "<h2>Script Console</h2><textarea></textarea>")
        if path == "/debug/pprof/":
            return 200, html_ok, page(
                "pprof", "<h1>/debug/pprof/</h1><a href=\"heap\">heap</a>"
                "<a href=\"goroutine\">goroutine</a>")
        if path == "/actuator":
            return 200, {
                "Content-Type": "application/vnd.spring-boot.actuator.v3+json"}, \
                json.dumps({"_links": {
                    "self": {"href": "/actuator"},
                    "env": {"href": "/actuator/env"},
                    "heapdump": {"href": "/actuator/heapdump"}}}).encode()
        if path == "/swagger-ui.html":
            return 200, html_ok, page(
                "Swagger UI", "<div id='swagger-ui'></div><script>SwaggerUIBundle"
                "({url:'/v3/api-docs'});</script>")
        if path == "/api/dashboards/home":
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"dashboard": {"title": "Home", "uid": "home"}}).encode()
        if path == "/solr/":
            return 200, html_ok, page(
                "Solr Admin", "<h1>Solr Admin</h1><ul><li>Core Selector</li></ul>")
        if path == "/api/overview":
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"management_version": "3.13.0", "rabbitmq_version": "3.13.0",
                 "queue_totals": {"messages": 0}}).encode()
        if path == "/debug.log":
            return 200, {"Content-Type": "text/plain"}, (
                b"2026-10-23 10:00:00 ERROR synthetic failure\n"
                b"2026-10-23 10:00:01 WARN synthetic warning\n")
        if path == "/uploads/":
            return 200, html_ok, page(
                "Index of /uploads", "<h1>Index of /uploads</h1><ul>"
                "<li><a href='notes.txt'>notes.txt</a></li>"
                "<li><a href='backup.tar.gz'>backup.tar.gz</a></li></ul>")
        if path == "/assets/":
            return 200, html_ok, page(
                "Index of /assets", "<h1>Index of /assets</h1><ul>"
                "<li><a href='app.js'>app.js</a></li></ul>")

        # ---- behaviour-shaped classes ------------------------------------
        if path == "/admin-roles":
            if method == "PUT":
                return 200, {"Content-Type": "application/json"}, b'{"ok": true}'
            return 200, {"Content-Type": "application/json"}, b'{"roles": []}'
        if path == "/internal/tickets/latest":
            return 200, {"Content-Type": "application/json"}, json.dumps(
                [{"id": 1, "title": "synthetic ticket"}]).encode()
        if path == "/oauth2/authorize":
            target = urllib.parse.parse_qs(query).get("redirect_uri",
                                                      ["/home"])[0]
            return 302, {"Location": target}, b""
        if path == "/api/user":
            params = urllib.parse.parse_qs(query)
            cb = params.get("callback", [""])[0]
            payload = '{"id": 1, "name": "alice"}'
            if cb:
                return 200, {"Content-Type": "application/javascript"}, (
                    f"{cb}({payload});").encode()
            return 200, {"Content-Type": "application/json"}, payload.encode()
        if path == "/biz/admin":
            return 200, html_ok, page("Internal admin", "<p>Admin</p>")
        if path == "/account/settings/.css":
            return 200, {"Content-Type": "text/css",
                         "Cache-Control": "public, max-age=120"}, (
                page("Account settings", "<p>alice@lab.test</p>"))
        if path == "/dashboard":
            return 200, {"Content-Type": "text/html; charset=utf-8",
                         "Cache-Control": "public, max-age=60",
                         "Set-Cookie": "sid=lab-session; Path=/"}, (
                page("Dashboard", "<p>private dashboard</p>"))
        if path == "/home":
            return 200, html_ok, page("Home", "<p>home</p>")
        if path == "/plain":
            return 200, html_ok, page("Plain", "<p>plain</p>")
        if path == "/about":
            return 200, html_ok, page("About", "<p>about the lab</p>")

        # ---- account / input classes -------------------------------------
        if path == "/login":
            if method == "POST":
                return 200, html_ok, page("Login", "<p>Invalid password</p>")
            return 200, html_ok, page(
                "Login", "<form method='post' action='/login'>"
                "<input name='username'><input name='password' type='password'>"
                "</form>")
        if path == "/forgot-password":
            user = urllib.parse.parse_qs(query).get("username", [""])[0]
            if user == "alice":
                return 200, html_ok, page("Reset", "<p>Reset link sent</p>")
            return 200, html_ok, page(
                "Reset", "<p>No user with that email does exist</p>")
        if path == "/api/users/1":
            return 200, {"Content-Type": "application/json"}, b'{"id": 1}'
        if path == "/api/items":
            ident = urllib.parse.parse_qs(query).get("identifier", [""])[0]
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"identifier": ident, "items": []}).encode()
        if path == "/search":
            q = urllib.parse.parse_qs(query).get("q", [""])[0]
            return 200, html_ok, page(
                "Search", f"<p>results for {html.escape(q)}</p>")

        return 404, html_ok, page("Not found", "<p>not found</p>")


def main() -> int:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"[lab] exposure-library listening on http://{HOST}:{PORT}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
