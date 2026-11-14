"""Error-evidence batch lab: INVENTED error pages, forms and decoys.

Every scenario is synthetic and locally served. Nothing is copied from a real
CVE, vendor advisory or write-up: the bodies are ordinary framework error
output shapes (MySQL/PostgreSQL/PDO, Python, Java, PHP, ASP.NET, Laravel,
Werkzeug) written for this fixture, plus forms with sink-shaped parameter
names and lookalike pages that must stay quiet.

The lab answers on a loopback alias (default 127.0.0.2:80) so the real
pipeline, which builds URLs from the hostname, can reach it without touching
the 127.0.0.1:80 fixture another lab owns.

Run:  python labs/error-evidence-lab/lab_app.py [--host 127.0.0.2] [--port 80]
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTES: dict[str, tuple[int, dict[str, str], bytes]] = {}


def add(path: str, body: bytes | str, status: int = 200,
        content_type: str = "text/html") -> None:
    ROUTES[path] = (status, {"Content-Type": content_type},
                    body.encode() if isinstance(body, str) else body)


def html(title: str, body: str) -> bytes:
    return (f"<!doctype html><html><head><title>{title}</title></head>"
            f"<body><h1>{title}</h1>{body}</body></html>").encode()


# ---------------------------------------------------------------------------
# Positive error-evidence routes (the format detectors must see these).
# ---------------------------------------------------------------------------

add("/debug/mysql", """<!doctype html><html><head><title>Database error</title></head><body>
<h1>Query failed</h1>
<p>You have an error in your SQL syntax; check the manual that corresponds to
your MySQL server version for the right syntax to use near '' at line 1</p>
</body></html>""")

add("/api/orders", """<!doctype html><html><head><title>Order lookup</title></head><body>
<b>Warning</b>:  pg_query(): Query failed: ERROR: syntax error at or near ")"
LINE 1: SELECT id, total FROM orders WHERE id =
        ^ in <b>/srv/app/orders.php</b> on line <b>18</b><br />
</body></html>""")

add("/report", """<!doctype html><html><head><title>Internal Server Error</title></head><body>
<h1>Internal Server Error</h1>
<pre>Traceback (most recent call last):
  File "/srv/app/reports.py", line 42, in render
    total = sum(row["amount"] for row in rows)
TypeError: unsupported operand type(s) for +: 'int' and 'str'</pre>
</body></html>""")

add("/servlet/quote", """<!doctype html><html><head><title>HTTP Status 500</title></head><body>
<h1>HTTP Status 500 - Internal Server Error</h1>
<pre>java.lang.NullPointerException
\tat com.acme.quote.QuoteService.total(QuoteService.java:88)
\tat com.acme.quote.QuoteServlet.doGet(QuoteServlet.java:41)</pre>
</body></html>""")

add("/portal/error", """<!doctype html><html><head><title>Server Error</title></head><body>
<h1>Server Error in '/' Application.</h1>
<p><b>Exception Details:</b> System.NullReferenceException: Object reference not
set to an instance of an object.</p>
<pre>Stack Trace:
[NullReferenceException: Object reference not set to an instance of an object.]
   at Portal.Default.Page_Load(Object sender, EventArgs e) +42
   at System.Web.UI.Page.ProcessRequestMain(Boolean includeStagesBeforeAsyncPoint)</pre>
</body></html>""")

add("/legacy/index.php", """<br />
<b>Fatal error</b>:  Uncaught Error: Call to undefined function pg_connect()
in /var/www/legacy/index.php:12
Stack trace:
#0 {main}
  thrown in /var/www/legacy/index.php on line 12<br />
""")

add("/whoops", """<!doctype html><html><head><title>Whoops</title></head><body>
<h1>Whoops! There was an error.</h1>
<p>Ignition could not render this exception because the debug view is enabled
in production.</p>
</body></html>""")

add("/console", """<!doctype html><html><head><title>Debugger</title></head><body>
<h1>Werkzeug Debugger</h1>
<p>The debugger is active. Console locked.</p>
<pre>Traceback (most recent call last):
  File "/srv/app/wsgi.py", line 9, in app
    raise RuntimeError("boom")</pre>
</body></html>""")

# ---------------------------------------------------------------------------
# Positive behavioural routes: a sink-shaped form field or query parameter.
# The bridge must queue ONE probe for each; nothing here executes.
# ---------------------------------------------------------------------------

add("/download", html("Downloads", """
<p><a href="/download?file=report.txt">Annual report</a></p>
<p><a href="/download?file=notes.txt">Meeting notes</a></p>"""))

add("/view", html("Document viewer", """
<p><a href="/view?page=home">Home</a></p>
<p><a href="/view?page=pricing">Pricing</a></p>"""))

add("/ping", html("Network tools", """
<form method="post" action="/ping">
  <input name="host" type="text" value="127.0.0.1">
  <input type="submit" name="Submit" value="Ping">
</form>"""))

add("/run", html("Maintenance", """
<form method="post" action="/run">
  <input name="cmd" type="text">
  <input type="submit" name="Run" value="Run">
</form>"""))

add("/go", html("Continue", """
<p><a href="/go?next=/home">Continue to home</a></p>"""))

add("/fetch", html("Fetch a page", """
<p><a href="/fetch?url=http://example.test/">Fetch example</a></p>"""))

add("/upload", html("Upload a report", """
<form method="post" action="/upload" enctype="multipart/form-data">
  <input type="file" name="uploaded">
  <input type="hidden" name="MAX_FILE_SIZE" value="100000">
  <input type="submit" name="Upload" value="Upload">
</form>"""))

add("/items", html("Items", """
<p><a href="/items?cat=books">Books</a></p>
<p><a href="/items?cat=music">Music</a></p>"""))

add("/catalog", html("Catalog", """
<p><a href="/catalog?product=42">Product 42</a></p>
<p><a href="/catalog?product=43">Product 43</a></p>"""))

add("/search", html("Search", """
<p>Results for hello.</p>
<form action="/search"><input name="q" type="text"><input type="submit" name="go" value="Search"></form>"""))

add("/comment", html("Leave a comment", """
<form method="post" action="/comment">
  <textarea name="comment"></textarea>
  <input type="submit" name="post" value="Post">
</form>"""))

# ---------------------------------------------------------------------------
# Credential-shaped documents.
# ---------------------------------------------------------------------------

add("/latest/meta-data/", """ami-id
ami-launch-index
ami-manifest-path
hostname
instance-id
instance-type
local-ipv4
placement/availability-zone
public-keys/
""", content_type="text/plain")

add("/latest/meta-data/iam/security-credentials/app-role", b"""{
  "Code": "Success", "LastUpdated": "2026-10-27T00:00:00Z",
  "Type": "AWS-HMAC", "AccessKeyId": "ASIAEXAMPLEONLY0000",
  "SecretAccessKey": "not-a-real-secret", "Token": "not-a-real-token",
  "Expiration": "2026-10-27T06:00:00Z"
}""", content_type="application/json")

add("/backup/id_rsa", b"""-----BEGIN RSA PRIVATE KEY-----
not-a-real-key-material-for-the-fixture-only
-----END RSA PRIVATE KEY-----
""", content_type="text/plain")

add("/backup/deploy_key", b"""-----BEGIN OPENSSH PRIVATE KEY-----
not-a-real-key-material-for-the-fixture-only
-----END OPENSSH PRIVATE KEY-----
""", content_type="text/plain")

# ---------------------------------------------------------------------------
# Decoys: prose that talks about errors, generic slots, and auth redirects.
# ---------------------------------------------------------------------------

add("/docs/metadata", """<!doctype html><html><head><title>Instance metadata</title></head><body>
<h1>Instance metadata</h1>
<p>The metadata service at 169.254.169.254 exposes ami-id, instance-id and
instance-type. Applications should require IMDSv2 tokens.</p></body></html>""")

add("/docs/ssh", """<!doctype html><html><head><title>SSH key formats</title></head><body>
<h1>SSH key formats</h1>
<p>A private key file starts with the line -----BEGIN RSA PRIVATE KEY----- and
must never be committed to a repository.</p></body></html>""")

add("/kb/sql-syntax", """<!doctype html><html><head><title>Common SQL errors</title></head><body>
<h1>Common SQL errors</h1>
<p>A syntax error usually means a missing quote or a reserved word used as a
column name. Read the driver's message and compare it with the query you
intended to run.</p></body></html>""")

add("/blog/stack-traces", """<!doctype html><html><head><title>Reading a stack trace</title></head><body>
<h1>Reading a stack trace</h1>
<p>A stack trace lists the active stack frames at the moment an exception was
raised. Production systems should log it and show a generic error page.</p>
</body></html>""")

add("/login", html("Sign in", """
<form method="post" action="/login">
  <input name="username" type="text">
  <input name="password" type="password">
  <input type="submit" name="submit" value="Sign in">
</form>"""))
ROUTES["/login"] = (302, {"Content-Type": "text/html", "Location": "/signin"},
                    b"<html><body>Redirecting</body></html>")

add("/admin", """<html><body>Redirecting to sign in</body></html>""", 302)
ROUTES["/admin"] = (302, {"Content-Type": "text/html", "Location": "/login"},
                    ROUTES["/admin"][2])

add("/signin", html("Sign in", """<p>Please sign in.</p>"""))
add("/health", b'{"status":"ok","uptime":42}', content_type="application/json")
add("/about", html("About", """<p>We build synthetic fixtures.</p>"""))

add("/profile", html("Profile", """
<form method="post" action="/profile">
  <input name="username" type="text">
  <input name="email" type="email">
  <input name="password" type="password">
  <input type="submit" name="save" value="Save">
</form>"""))

add("/settings", html("Settings", """
<form method="post" action="/settings">
  <input name="name" type="text">
  <select name="default"><option>compact</option><option>full</option></select>
  <input type="submit" name="save" value="Save">
</form>"""))

add("/token", html("Confirm", """
<form method="post" action="/token">
  <input type="hidden" name="csrf_token" value="not-a-real-token">
  <input type="submit" name="confirm" value="Confirm">
</form>"""))

add("/language", html("Language", """
<form action="/language">
  <select name="lang"><option>en</option><option>fr</option></select>
</form>"""))

add("/account", html("Account", """
<p><a href="/account?id=7">Your account</a></p>"""))

add("/feedback", html("Feedback", """
<form method="post" action="/feedback">
  <textarea name="message"></textarea>
  <input type="submit" name="send" value="Send">
</form>"""))


INDEX = ("<!doctype html><html><head><title>Error evidence lab</title></head>"
         "<body><h1>Error evidence lab</h1><ul>"
         + "".join(f'<li><a href="{p}">{p}</a></li>' for p in ROUTES)
         + "</ul></body></html>").encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            self._send(200, INDEX, {"Content-Type": "text/html"})
            return
        entry = ROUTES.get(path)
        if entry is None:
            self._send(404, b"not found", {"Content-Type": "text/plain"})
            return
        status, headers, body = entry
        self._send(status, body, headers)

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_POST(self):  # noqa: N802
        # Nothing mutates state; answer like GET so a crawler probing a form
        # action cannot change the fixture.
        self.do_GET()

    def _send(self, status: int, body: bytes,
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.2")
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"error-evidence lab on http://{args.host}:{args.port}/ "
          f"({len(ROUTES)} routes)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
