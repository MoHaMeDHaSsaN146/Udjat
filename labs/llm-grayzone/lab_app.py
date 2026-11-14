"""The shapes the LLM gray-zone layer exists for — and the ones it must not touch.

Every route here serves a machine document (never HTML) so it can reach
`_gray_zone_metas()` at all: the engine skips HTML media by design, which is
why the 187-class matrix produces zero gray-zone candidates.

  GRAY (refused by the deterministic guard, reviewed when the layer is on)
    /docs/advisory/passwd-snippet   text/plain, 2 colon records: a truncated
                                    snippet under a documentation route. Is it
                                    a real file, or an article that trimmed it?
    /p/9                            text/plain, YAML with 2 paths: a spec paste
                                    on a neutral route (`_openapi_document`
                                    wants a document media type or an artifact
                                    name in the path).

  ALLOWED (deterministic guard already clears these — no call, no cost)
    /docs/advisory/apache-2-4-49    text/plain, 7 accounts: a real artifact on
                                    a documentation-looking route.
    /openapi.yaml                   application/yaml with 2 paths.
    /internal/config                single-section git config.

  CONTROL (HTML: never reviewed)
    /guide/passwd-format            article quoting the format inside <pre>.

    python labs/llm-grayzone/lab_app.py [--port N]
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PASSWD_FRAGMENT = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
PASSWD_REAL = "".join(
    f"{name}:x:{uid}:{uid}:{name}:/home/{name}:/bin/sh\n"
    for name, uid in [("root", 0), ("daemon", 1), ("bin", 2), ("sys", 3),
                      ("sync", 4), ("www-data", 33), ("backup", 34)]
)
SPEC_YAML = (
    "openapi: 3.0.1\n"
    "info:\n"
    "  title: Billing\n"
    "  version: 1.0.0\n"
    "paths:\n"
    "  /invoices:\n"
    "    get:\n"
    "      summary: list invoices\n"
    "  /customers:\n"
    "    get:\n"
    "      summary: list customers\n"
)
GIT_CONFIG = "[core]\n\tbare = false\n\trepositoryformatversion = 0\n"

GUIDE = (
    "<!doctype html><html><head><title>passwd file format</title></head><body>"
    "<h1>passwd file format</h1>"
    "<p>A passwd file has one account per line, seven colon-separated fields."
    "</p><pre>root:x:0:0:root:/root:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin</pre>"
    "<p>Never serve this file from a web root.</p></body></html>"
)

ROUTES = {
    "/docs/advisory/passwd-snippet": (
        200, {"Content-Type": "text/plain; charset=utf-8"},
        PASSWD_FRAGMENT.encode()),
    "/docs/advisory/apache-2-4-49": (
        200, {"Content-Type": "text/plain; charset=utf-8"},
        PASSWD_REAL.encode()),
    "/p/9": (
        200, {"Content-Type": "text/plain; charset=utf-8"},
        SPEC_YAML.encode()),
    "/openapi.yaml": (
        200, {"Content-Type": "application/yaml"},
        SPEC_YAML.encode()),
    "/internal/config": (
        200, {"Content-Type": "text/plain; charset=utf-8"},
        GIT_CONFIG.encode()),
    "/guide/passwd-format": (
        200, {"Content-Type": "text/html; charset=utf-8"},
        GUIDE.encode()),
}

INDEX = (
    "<!doctype html><html><head><title>llm gray zone</title></head><body>"
    "<h1>llm gray zone</h1><ul>"
    + "".join(f'<li><a href="{path}">{path}</a></li>' for path in ROUTES)
    + "</ul></body></html>"
).encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "nginx/1.24.0"

        def do_GET(self):  # noqa: N802 (stdlib naming)
            path = self.path.split("?", 1)[0]
            if path == "/":
                return self._send(200, {"Content-Type": "text/html; charset=utf-8"},
                                  INDEX)
            if path == "/__lab_id__":
                return self._send(200, {"Content-Type": "application/json"},
                                  b'{"lab": "llm-grayzone"}')
            entry = ROUTES.get(path)
            if entry is None:
                return self._send(404, {"Content-Type": "text/html"},
                                  b"<html><body>404</body></html>")
            status, headers, body = entry
            return self._send(status, headers, body)

        def _send(self, status, headers, body):
            self.send_response(status)
            ctype = headers.get("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep the lab quiet
            return

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"llm-grayzone on http://127.0.0.1:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
