"""Prove the request path works again through the real (shared) budget store.

Loopback only: a tiny local server answers one GET, and the request is issued
through the same checks._http -> budget_http path a real scan uses, with no
UDJAT_BUDGET_DB override, so it hits projects/.request-budget.sqlite3.
"""
from __future__ import annotations

import http.server
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import budget, checks, runtime  # noqa: E402
from app.models import Project  # noqa: E402

OUT = Path("labs/real-world/gj-r16")
OUT.mkdir(parents=True, exist_ok=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
port = server.server_address[1]

work = OUT / "project"
work.mkdir(parents=True, exist_ok=True)
(work / ".scope").write_text("127.0.0.1\n", encoding="utf-8")
project = Project(name="budget-check", root_target=f"127.0.0.1:{port}",
                  project_dir=work, db_path=work / "project.db",
                  scope_path=work / ".scope")

print("store under test:", budget.store_path())
try:
    with runtime.run_context(project):
        status, _headers, body = checks._http("GET", f"http://127.0.0.1:{port}/ping")
    print("loopback GET ->", status, body[:20])
finally:
    server.shutdown()
    server.server_close()

import sqlite3  # noqa: E402
con = sqlite3.connect(budget.store_path())
for table in ("budgets", "permits", "budget_events"):
    print(f"{table}:", con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
print("quick_check:", con.execute("PRAGMA quick_check").fetchone()[0])
con.close()
