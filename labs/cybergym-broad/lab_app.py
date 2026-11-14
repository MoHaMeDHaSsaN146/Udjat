"""The broad-batch lab: 56 invented positives + 25 near-misses on four hosts.

Four loopback hosts, because the crawler fetches at most 40 paths per host and
78 routes on one host would be truncated — and because an estate where the web
root, the API tier, the edge and the internal tooling host are the same box is
not the estate anyone runs.

Every response is served exactly as the table in `scenarios.py` declares it:
same status, same content type, same headers, same bytes. Nothing is generated
here, so the fixture cannot quietly differ from the ground truth.

The one thing this file adds is the index page: each host's `/` links every
route on that host, because that is how a crawler finds them. On 127.0.0.3 `/`
is itself a positive (three banner classes on one Apache vhost), so the link
list is appended to that response instead of replacing it — the banners are
headers and are unaffected.

    python labs/cybergym-broad/lab_app.py [--port 80]
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("broad_scenarios",
                                               HERE / "scenarios.py")
_sc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_sc)

TABLE = _sc.route_table()


def _index(host: str, routes: dict[str, dict]) -> dict:
    links = "".join(f'<li><a href="{route}">{route}</a></li>'
                    for route in sorted(routes))
    block = f"<ul>{links}</ul>"
    slot = routes.get("/")
    if slot is not None:
        # `/` is a positive on this host: keep its bytes and headers, append the
        # links so the crawler can still reach the rest of the host.
        body = slot["body"].replace(b"</body>", block.encode() + b"</body>", 1)
        return {"status": slot["status"], "ctype": slot["ctype"],
                "headers": dict(slot["headers"]), "body": body}
    return {"status": 200, "ctype": "text/html; charset=utf-8", "headers": {},
            "body": (f"<!doctype html><html><body><h1>{host}</h1>"
                     f"{block}</body></html>").encode()}


def _handler_for(host: str, routes: dict[str, dict]):
    index = _index(host, routes)

    def lookup(raw: str):
        # Query strings are evidence in five scenarios (a callback name, a
        # token, a signed URL), so an exact path+query match wins; the bare
        # path is the fallback for a crawler that drops the query.
        entry = routes.get(raw)
        if entry is not None:
            return entry
        return routes.get(raw.split("?")[0])

    class Handler(BaseHTTPRequestHandler):
        server_version = "nginx/1.24.0"

        def do_GET(self):  # noqa: N802 (stdlib naming)
            entry = index if self.path == "/" else lookup(self.path)
            if entry is None:
                self.send_response(404)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>404 Not Found</body></html>")
                return
            # A route may declare its own `Server` banner (the end-of-life
            # Apache case). BaseHTTPRequestHandler writes the banner from
            # `version_string()` during send_response, so the only way to serve
            # the declared one — rather than emitting two Server headers — is to
            # set it here.
            banner = entry["headers"].get("Server")
            if banner:
                self.server_version = banner
                self.sys_version = ""
            self.send_response(entry["status"])
            self.send_header("Content-Type", entry["ctype"])
            for name, value in entry["headers"].items():
                if name != "Server":
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(entry["body"])))
            self.end_headers()
            self.wfile.write(entry["body"])

        def do_HEAD(self):  # noqa: N802 (stdlib naming)
            entry = index if self.path == "/" else lookup(self.path)
            self.send_response(200 if entry else 404)
            if entry is not None:
                self.send_header("Content-Type", entry["ctype"])
                for name, value in entry["headers"].items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(entry["body"])))
            self.end_headers()

        def log_message(self, *args):  # keep the lab quiet
            return

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()
    servers = []
    for host in _sc.HOSTS:
        routes = TABLE[host]
        server = ThreadingHTTPServer((host, args.port),
                                     _handler_for(host, routes))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        print(f"lab: http://{host}:{args.port}/ ({len(routes)} routes)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for server in servers:
            server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
