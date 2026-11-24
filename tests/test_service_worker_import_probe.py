"""Cross-origin importScripts is the finding; a same-origin import is normal."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import service_worker_import_probe as module
from app.capabilities.base import Context

_CROSS = ("self.addEventListener('install', () => {});\n"
          "importScripts('https://cdn.example.net/worker-lib.js');\n")
_SAME = ("self.addEventListener('install', () => {});\n"
         "importScripts('/static/vendor.js');\n")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/sw.js" and self.server.mode == "cross":
            body = _CROSS
        elif self.path == "/sw.js" and self.server.mode == "same":
            body = _SAME
        else:
            body = "not found"
        raw = body.encode()
        self.send_response(200 if self.path == "/sw.js" else 404)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ServiceWorkerImportTests(unittest.TestCase):
    def server(self, mode):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        srv.mode = mode
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        host, port = srv.server_address
        return f"http://{host}:{port}"

    def test_cross_origin_import_is_a_candidate(self):
        ctx = Context(self.server("cross"), opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("cdn.example.net", result.raw["cross_origin"][0])

    def test_same_origin_import_is_negative(self):
        ctx = Context(self.server("same"), opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_worker_at_all_is_negative(self):
        ctx = Context(self.server("none"), opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertIn("No service worker", result.title)

    def test_at_most_four_requests(self):
        ctx = Context(self.server("cross"), opener=urllib.request.urlopen)
        module.run(ctx)
        self.assertLessEqual(ctx.requests, 4)


if __name__ == "__main__":
    unittest.main()
