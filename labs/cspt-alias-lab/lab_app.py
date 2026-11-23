"""Loopback lab for the CSPT and static-alias detectors.

Run it on Kali (never on Windows)::

    ~/udjat-venv/bin/python labs/cspt-alias-lab/lab_app.py --port 8788

The app models three levels of each class:

CSPT (client-side path traversal)
  L1  ``/l1``      literal prefix + ``location.hash``            -> fetch
  L2  ``/l2``      a function returns a query value, then axios
  L3  ``/l3``      template literal builds the path, then fetch
  negative ``/negative``  a numeric allow-list guards the value
  inline   ``/inline``    the same sink in an inline script

Static alias traversal
  L1  ``/static``   no trailing slash in the location
  L2  ``/assets``   a second unsafe prefix
  L3  ``/media``    a third unsafe prefix
  safe ``/safe/``   the correctly slashed form; ``/safe../robots.txt`` is 404

The alias branch is what an nginx ``alias`` without a trailing slash does: the
raw request is matched as a string, the prefix is stripped, and the remainder
(``../robots.txt``) is resolved by the filesystem.  The three traversal shapes
the detector sends all reach the same handler.  Everything is in memory, so the
fixture never writes into the repository.
"""
from __future__ import annotations

import argparse
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROBOTS = b"User-agent: *\nDisallow: /udjat-lab-canary-root\n"
CSS = b"body { font-family: sans-serif; }\n"

L1_JS = b"""const noteId = location.hash.slice(1);
fetch('/api/notes/' + noteId).then(r => r.json());
"""

L2_JS = b"""function refFromQuery() {
  return new URLSearchParams(location.search).get('ref');
}
const item = refFromQuery();
axios.get('/api/items/' + item);
"""

L3_JS = b"""const endpoint = `/api/notes/${window.location.pathname.split('/').pop()}`;
fetch(endpoint).then(r => r.json());
"""

NEGATIVE_JS = b"""const noteId = location.hash.slice(1);
if (!/^\\d+$/.test(noteId)) { throw new Error('bad id'); }
fetch('/api/notes/' + noteId);
"""

INLINE_JS = b"""const id = location.hash.slice(1); fetch('/api/notes/' + id);
"""


def _page(script: str) -> bytes:
    return (f"""<!doctype html>
<html><head><title>Udjat CSPT lab</title>
<link rel="stylesheet" href="/static/a.css"></head>
<body><div id="app">lab</div>
<script src="{script}"></script></body></html>
""").encode()


PAGES = {
    "/": _page("/static/l1.js"),
    "/l1": _page("/static/l1.js"),
    "/l2": _page("/static/l2.js"),
    "/l3": _page("/static/l3.js"),
    "/negative": _page("/static/negative.js"),
    "/inline": (b"<!doctype html><html><body><script>"
                + INLINE_JS + b"</script></body></html>"),
}

SCRIPTS = {
    "/static/l1.js": L1_JS,
    "/static/l2.js": L2_JS,
    "/static/l3.js": L3_JS,
    "/static/negative.js": NEGATIVE_JS,
}

ASSETS = {
    "/static/a.css": CSS,
    "/assets/a.css": CSS,
    "/media/a.css": CSS,
    "/safe/a.css": CSS,
}

ALIAS_PREFIXES = ("/static", "/assets", "/media")


def resolve(raw_path: str) -> tuple[bytes, str, int] | None:
    """Map one raw request path to (body, content_type, status)."""
    raw = raw_path.split("?", 1)[0].split("#", 1)[0]
    decoded = urllib.parse.unquote(raw)

    # nginx alias without a trailing slash: /static../robots.txt.  The decoder
    # handles the %2f and %2e%2e spellings the detector also sends.
    for prefix in ALIAS_PREFIXES:
        if decoded.startswith(prefix + ".."):
            rest = decoded[len(prefix) + 2:]
            if rest == "/robots.txt":
                return ROBOTS, "text/plain; charset=utf-8", 200
            return None

    if decoded in ASSETS:
        return ASSETS[decoded], "text/css; charset=utf-8", 200
    if decoded.startswith("/safe..") or decoded.startswith("/safe/"):
        return None

    if decoded == "/robots.txt":
        return ROBOTS, "text/plain; charset=utf-8", 200
    if decoded in PAGES:
        return PAGES[decoded], "text/html; charset=utf-8", 200
    if decoded in SCRIPTS:
        return SCRIPTS[decoded], "application/javascript; charset=utf-8", 200
    if decoded.startswith("/api/"):
        return b'{"note": "lab"}', "application/json", 200
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "UdjatCsptAliasLab/1"

    def do_GET(self) -> None:  # noqa: N802 (stdlib name)
        resolved = resolve(self.path)
        if resolved is None:
            body, ctype, status = b"not found\n", "text/plain", 404
        else:
            body, ctype, status = resolved
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


def serve(port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8788)
    args = parser.parse_args()
    server = serve(args.port)
    port = server.server_address[1]
    print(json.dumps({"url": f"http://127.0.0.1:{port}",
                      "levels": {"/l1": "exact", "/l2": "renamed",
                                 "/l3": "structural",
                                 "/negative": "control",
                                 "/static": "alias-l1",
                                 "/assets": "alias-l2",
                                 "/media": "alias-l3",
                                 "/safe": "alias-control"}}))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def start_in_thread() -> tuple[ThreadingHTTPServer, str]:
    server = serve(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


if __name__ == "__main__":
    raise SystemExit(main())
