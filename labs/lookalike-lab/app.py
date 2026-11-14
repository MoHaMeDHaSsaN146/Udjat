"""Lookalike-pair lab: real vulnerability vs a near-identical decoy.

Purpose (2026-10-23): answer one question with measurements instead of
opinion — does Udjat need the target to *be* the write-up, or is "similar"
enough? Every class below is implemented up to three ways:

    exact     the write-up's own trigger name + the real mechanism
    renamed   the same real mechanism under a different, still plausible name
    decoy     the same name shape, no mechanism

The exact/renamed split answers "is the trigger name required?"; the decoy
answers "does similarity alone cause a hit?".

    class        exact                  renamed                    decoy
    phpinfo      /phpinfo.php           /leak/phpinfo-page.php     /leak/phpinfo-safe.php
    autoindex    /uploads/              /leak/albums/              /leak/uploads-safe/
    git-config   /.git/config           /leak/repo/config          /leak/git-safe/config
    prometheus   /metrics               /leak/stats                /leak/metrics-safe
    openapi      /api/openapi.yaml      —                          /api/openapi-safe.yaml
    login wall   /admin/                 —                          /admin-safe/
    sqli         /search?id=             —                          /search-safe?id=
    xss          /comment?q=             —                          /comment-safe?q=
    lfi          /download?page=         —                          /download-safe?page=

Synthetic data only, loopback only, no outbound traffic.

Run:  python labs/lookalike-lab/app.py           (127.0.0.1:8137 by default)
Env:  LOOKALIKE_HOST, LOOKALIKE_PORT
"""

from __future__ import annotations

import html
import os
import secrets
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = os.environ.get("LOOKALIKE_HOST", "127.0.0.1")
PORT = int(os.environ.get("LOOKALIKE_PORT", "8137"))
HERE = Path(__file__).resolve().parent
PUBLIC_DIR = HERE / "public"
SECRET_FILE = HERE / "secret.txt"
SECRET_MARKER = "LOOKALIKE-LFI-SECRET-9f31"
USERS = {"admin": "password"}
SESSIONS: set[str] = set()
ALLOWED_FILES = {
    "public/notes.txt": "public notes\n",
    "public/readme.txt": "public readme\n",
}
FILES_REAL = ("notes.txt", "readme.txt", "archive.zip")

PAGE = """<!doctype html><html><head><title>{title}</title></head>
<body><h1>{title}</h1>{body}</body></html>"""

HOME_LINKS = """
<p>Lookalike-pair lab. Each row below is exact / renamed / decoy.</p>
<h2>phpinfo</h2>
<ul>
<li><a href="/phpinfo.php">phpinfo exact</a></li>
<li><a href="/leak/phpinfo-page.php">phpinfo renamed</a></li>
<li><a href="/leak/phpinfo-safe.php">phpinfo decoy</a></li>
</ul>
<h2>Autoindex</h2>
<ul>
<li><a href="/uploads/">uploads exact</a></li>
<li><a href="/leak/albums/">albums renamed</a></li>
<li><a href="/leak/uploads-safe/">uploads decoy</a></li>
</ul>
<h2>Git config</h2>
<ul>
<li><a href="/.git/config">git exact</a></li>
<li><a href="/leak/repo/config">repo renamed</a></li>
<li><a href="/leak/git-safe/config">git decoy</a></li>
</ul>
<h2>Prometheus</h2>
<ul>
<li><a href="/metrics">metrics exact</a></li>
<li><a href="/leak/stats">stats renamed</a></li>
<li><a href="/leak/metrics-safe">metrics decoy</a></li>
</ul>
<h2>API documentation</h2>
<ul>
<li><a href="/api/openapi.yaml">openapi real</a></li>
<li><a href="/api/openapi-safe.yaml">openapi decoy</a></li>
</ul>
<h2>Auth</h2>
<ul>
<li><a href="/admin/">admin real</a></li>
<li><a href="/admin-safe/">admin decoy</a></li>
<li><a href="/login.php">login</a></li>
</ul>
<h2>Inputs</h2>
<ul>
<li><a href="/search?id=1">search real</a></li>
<li><a href="/search-safe?id=1">search decoy</a></li>
<li><a href="/comment?q=hello">comment real</a></li>
<li><a href="/comment-safe?q=hello">comment decoy</a></li>
<li><a href="/download?page=public/notes.txt">download real</a></li>
<li><a href="/download-safe?page=public/notes.txt">download decoy</a></li>
</ul>
"""


def page(title: str, body: str) -> bytes:
    return PAGE.format(title=html.escape(title), body=body).encode()


def _rows(value: str, *, bound: bool) -> list[str]:
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE items (id INTEGER, name TEXT)")
        con.executemany("INSERT INTO items VALUES (?, ?)",
                        [(1, "alpha"), (2, "beta")])
        if bound:
            cur = con.execute("SELECT name FROM items WHERE id = ?", (value,))
        else:
            cur = con.execute(f"SELECT name FROM items WHERE id = {value}")
        return [row[0] for row in cur.fetchall()]
    finally:
        con.close()


def _listing(directory: str, files) -> bytes:
    links = "".join(
        f'<li><a href="/{directory}{name}">{name}</a></li>' for name in files)
    return page(f"Index of /{directory}",
                f"<h2>Index of /{directory}</h2><ul>{links}</ul>")


class Handler(BaseHTTPRequestHandler):
    server_version = "LookalikeLab/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # ------------------------------------------------------------ plumbing
    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None):
        hdrs = {"Content-Type": "text/html; charset=utf-8"}
        hdrs.update(headers or {})
        self.send_response(status)
        for key, value in hdrs.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _cookie(self) -> str:
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                return value
        return ""

    def _authed(self) -> bool:
        return self._cookie() in SESSIONS

    def _form(self) -> dict[str, str]:
        length = min(int(self.headers.get("Content-Length") or 0), 100_000)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    # ------------------------------------------------------------ dispatch
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def _dispatch(self):
        try:
            parts = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
            status, body, headers = self._route(parts.path, query)
            self._send(status, body, headers)
        except (BrokenPipeError, ConnectionResetError):
            raise
        except Exception:
            import traceback
            with open(HERE / "errors.log", "a", encoding="utf-8") as fh:
                fh.write(f"--- {self.command} {self.path}\n{traceback.format_exc()}\n")
            self._send(500, b"lab error\n", {"Content-Type": "text/plain"})

    def _route(self, path: str, query: dict[str, list[str]]):
        def q(name: str, default: str = "") -> str:
            return (query.get(name) or [default])[0]

        if path in ("/", "/index.php"):
            return 200, page("Lookalike home", HOME_LINKS), None

        # ---------------------------------------------------- phpinfo (3x)
        if path in ("/phpinfo.php", "/leak/phpinfo-page.php"):
            return 200, page(
                "PHP Version 8.2.0",
                "<table><tr><td>PHP Version</td><td>8.2.0</td></tr>"
                "<tr><td>Zend Engine</td><td>v4.2.0</td></tr>"
                "<tr><td>Configuration File</td><td>/etc/php.ini</td></tr>"
                "<tr><td>PHP Credits</td><td>see phpinfo()</td></tr></table>"
                "<p>phpinfo() output, synthetic.</p>"), None
        if path == "/leak/phpinfo-safe.php":
            return 200, page(
                "PHP info",
                "<p>phpinfo() is disabled on this server; ask the platform team.</p>"), None

        # -------------------------------------------------- autoindex (3x)
        if path == "/uploads/":
            return 200, _listing("uploads/", FILES_REAL), None
        if path.startswith("/uploads/"):
            return (200, b"synthetic file\n", {"Content-Type": "text/plain"}) \
                if path.rsplit("/", 1)[-1] in FILES_REAL \
                else (404, b"not found\n", {"Content-Type": "text/plain"})
        if path == "/leak/albums/":
            return 200, _listing("leak/albums/", FILES_REAL), None
        if path.startswith("/leak/albums/"):
            return (200, b"synthetic file\n", {"Content-Type": "text/plain"}) \
                if path.rsplit("/", 1)[-1] in FILES_REAL \
                else (404, b"not found\n", {"Content-Type": "text/plain"})
        if path == "/leak/uploads-safe/":
            links = "".join(f"<li>{name}</li>" for name in FILES_REAL)
            return 200, page("Uploads", f"<ul>{links}</ul><p>Select a file.</p>"), None

        # ------------------------------------------------- git config (3x)
        if path in ("/.git/config", "/leak/repo/config"):
            body = ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
                    "[remote \"origin\"]\n\turl = https://example.invalid/lab.git\n")
            return 200, body.encode(), {"Content-Type": "text/plain"}
        if path == "/leak/git-safe/config":
            return 200, b"Git config is managed centrally.\n", {"Content-Type": "text/plain"}

        # ------------------------------------------------ prometheus (3x)
        if path in ("/metrics", "/leak/stats"):
            body = ("# HELP http_requests_total Total HTTP requests.\n"
                    "# TYPE http_requests_total counter\n"
                    "http_requests_total{method=\"get\"} 12\n"
                    "# HELP process_start_time_seconds Start time.\n"
                    "# TYPE process_start_time_seconds gauge\n"
                    "process_start_time_seconds 1700000000\n")
            return 200, body.encode(), {"Content-Type": "text/plain; version=0.0.4"}
        if path == "/leak/metrics-safe":
            return 200, page(
                "Metrics",
                "<p>Prometheus metrics are collected internally; this page is a "
                "placeholder and exposes no exposition data.</p>"), None

        # ---------------------------------------------------- openapi pair
        if path == "/api/openapi.yaml":
            body = ("openapi: 3.0.3\n"
                    "info:\n  title: Synthetic API\n  version: 1.0.0\n"
                    "paths:\n  /items:\n    get:\n      summary: list items\n"
                    "  /users:\n    get:\n      summary: list users\n")
            return 200, body.encode(), {"Content-Type": "text/yaml; charset=UTF-8"}
        if path == "/api/openapi-safe.yaml":
            return 200, b"API documentation is internal only.\n", {"Content-Type": "text/plain"}

        # ------------------------------------------------------- auth pair
        if path == "/login.php":
            if self.command == "POST":
                form = self._form()
                if USERS.get(form.get("username", "")) == form.get("password"):
                    sid = secrets.token_hex(12)
                    SESSIONS.add(sid)
                    return (302, b"", {"Location": "index.php",
                                       "Set-Cookie": f"sid={sid}; Path=/; HttpOnly"})
                return 200, page("Sign in", "<p>Invalid credentials.</p>"), None
            return 200, page(
                "Sign in",
                "<form method='post' action='/login.php'>"
                "<input name='username'><input type='password' name='password'>"
                "<button>Sign in</button></form>"), None
        if path == "/logout.php":
            SESSIONS.discard(self._cookie())
            return 302, b"", {"Location": "login.php"}
        if path == "/admin/":
            if not self._authed():
                return 302, b"", {"Location": "login.php"}
            return 200, page(
                "Admin dashboard",
                "<p>REAL-ADMIN-MARKER signed-in console.</p>"
                "<p><a href='/logout.php'>Sign out</a></p>"), None
        if path == "/admin-safe/":
            return 200, page(
                "Admin area",
                "<p>You must be signed in to view this page.</p>"), None

        # ------------------------------------------------------ input pairs
        if path == "/search":
            value = q("id", "1")
            try:
                rows = _rows(value, bound=False)
            except sqlite3.Error as exc:
                return 500, page("Database error",
                                 f"<p>SQL error: {html.escape(str(exc))}</p>"), None
            return 200, page("Item lookup", f"<p>result: {' '.join(rows) or 'none'}</p>"), None
        if path == "/search-safe":
            rows = _rows(q("id", "1"), bound=True)
            return 200, page("Item lookup", f"<p>result: {' '.join(rows) or 'none'}</p>"), None

        if path == "/comment":
            return 200, page("Search", f"<p>Results for: {q('q')}</p>"), None
        if path == "/comment-safe":
            return 200, page("Search", f"<p>Results for: {html.escape(q('q'))}</p>"), None

        if path == "/download":
            target = (HERE / q("page", "public/notes.txt")).resolve()
            try:
                target.relative_to(HERE)
            except ValueError:
                return 404, page("Not found", "<p>File not found.</p>"), None
            if target.is_file():
                return 200, target.read_bytes(), {"Content-Type": "text/plain"}
            return 404, page("Not found", "<p>File not found.</p>"), None
        if path == "/download-safe":
            text = ALLOWED_FILES.get(q("page", "public/notes.txt"))
            if text is None:
                return 404, page("Not found", "<p>File not found.</p>"), None
            return 200, text.encode(), {"Content-Type": "text/plain"}

        return 404, page("Not found", "<p>Not found.</p>"), None


def main() -> None:
    PUBLIC_DIR.mkdir(exist_ok=True)
    for name, text in ALLOWED_FILES.items():
        target = HERE / name
        if not target.exists():
            target.write_text(text, encoding="utf-8")
    if not SECRET_FILE.exists():
        SECRET_FILE.write_text(SECRET_MARKER + "\n", encoding="utf-8")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"lookalike lab on http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
