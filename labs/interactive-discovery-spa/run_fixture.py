"""One local SPA-form comparison: browser_discovery vs interactive_discovery.

The page is served on loopback.  Its visible HTML contains a form action and a
script tag, but no ``/api/after`` URL; only the external script issues that
GET when the form's JavaScript submit handler intercepts the click.  The
script is deliberately not a target recipe: it is a minimal local fixture for
the one measured question.

Run on Kali only.  No external host is contacted.  The script creates a
throwaway project under the normal projects directory, runs the two collectors
in separate scans, prints the first-seen endpoint rows, and stops the server.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from app import db, runtime, sessions
from app.collectors import browser_discovery, interactive_discovery
from app.models import Project

HOST = "127.0.0.1"
PORT = 18081
ORIGIN = f"http://{HOST}:{PORT}"
PAGE = b"""<!doctype html>
<html><head><title>Local form fixture</title></head>
<body>
<main>
  <form id="search" method="post" action="/spa-submit">
    <label for="query">Query</label>
    <input id="query" name="query" type="text">
    <button type="submit">Search</button>
  </form>
  <div id="out"></div>
</main>
<script src="/app.js"></script>
</body></html>
"""
APP_JS = b"""document.getElementById('search').addEventListener('submit', async (event) => {
  event.preventDefault();
  const query = document.getElementById('query').value;
  const response = await fetch('/api/after?query=' + encodeURIComponent(query));
  const data = await response.json();
  document.getElementById('out').textContent = data.message;
});
"""
COUNTS = {"after": 0, "submit": 0, "spa": 0, "js": 0}


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/spa":
            COUNTS["spa"] += 1
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif path == "/app.js":
            COUNTS["js"] += 1
            self._send(200, APP_JS, "application/javascript; charset=utf-8")
        elif path == "/api/after":
            COUNTS["after"] += 1
            self._send(200, b'{"message":"fixture-result"}',
                       "application/json")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        if path == "/spa-submit":
            COUNTS["submit"] += 1
            self._send(200, b"submitted", "text/plain")
        else:
            self._send(404, b"not found", "text/plain")

    def log_message(self, *_args) -> None:
        return


def _wait_ready() -> None:
    for _ in range(100):
        try:
            with urllib.request.urlopen(ORIGIN + "/spa", timeout=0.5) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("fixture did not become ready")


def _project() -> Project:
    root = Path("/home/kali/udjat-run/projects") / (
        f"interactive-spa-{time.time_ns()}")
    root.mkdir(parents=True, exist_ok=True)
    (root / "runs").mkdir(exist_ok=True)
    db_path = root / "project.db"
    db.init_project_db(db_path)
    db.set_meta(db_path, "name", root.name)
    db.set_meta(db_path, "root_target", f"{HOST}:{PORT}")
    db.set_meta(db_path, "base_url", ORIGIN + "/spa")
    (root / ".scope").write_text(ORIGIN + "\n", encoding="utf-8")
    project = Project(
        name=root.name, root_target=f"{HOST}:{PORT}", project_dir=root,
        db_path=db_path, scope_path=root / ".scope",
    )
    sessions.save_session(
        project, "fixture", "operator", f"{HOST}:{PORT}", "fixture=ok")
    return project


def _summary(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def main() -> int:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _wait_ready()
    project = _project()
    try:
        browser_dir = Path("/tmp/interactive-spa-browser")
        browser_dir.mkdir(parents=True, exist_ok=True)
        browser_scan = db.create_scan(project.db_path)
        with runtime.run_context(project, browser_scan, session="fixture"):
            browser_discovery.run(project, browser_dir)

        interactive_dir = Path("/tmp/interactive-spa-interactive")
        interactive_dir.mkdir(parents=True, exist_ok=True)
        os.environ["UDJAT_INTERACTIVE_START_URL"] = ORIGIN + "/spa"
        os.environ["UDJAT_INTERACTIVE_SUBMIT"] = "allow"
        interactive_scan = db.create_scan(project.db_path)
        with runtime.run_context(project, interactive_scan, session="fixture"):
            interactive_discovery.run(project, interactive_dir)

        browser_rows = db.list_endpoints_for_scan(
            project.db_path, browser_scan)
        interactive_rows = db.list_endpoints_for_scan(
            project.db_path, interactive_scan)
        all_rows = db.list_endpoints(project.db_path, limit=200)
        result = {
            "project": project.name,
            "browser_scan": browser_scan,
            "interactive_scan": interactive_scan,
            "browser_summary": _summary(
                browser_dir / "browser-discovery.json"),
            "interactive_summary": _summary(
                interactive_dir / "interactive-discovery.json"),
            "browser_first_seen": browser_rows,
            "interactive_first_seen": interactive_rows,
            "all_endpoints": all_rows,
            "server_hits": dict(COUNTS),
            "page_html_has_api_after": b"/api/after" in PAGE,
            "app_js_has_api_after": b"/api/after" in APP_JS,
        }
        out = Path("/tmp/interactive-spa-result.json")
        out.write_text(json.dumps(result, indent=2, sort_keys=True),
                       encoding="utf-8")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
