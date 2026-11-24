"""PRSSI: a relative @import is a candidate, an absolute one is not."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import prssi_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        pages = {
            "/static/app.css": (b'@import "theme.css";\nbody{color:#000}',
                                "text/css"),
            "/static/abs.css": (b'@import "/theme.css";\nbody{color:#000}',
                                "text/css"),
            "/static/plain.css": (b"body{color:#000}", "text/css"),
            "/page": (b"<html></html>", "text/html"),
        }
        body, kind = pages.get(self.path, (b"missing", "text/plain"))
        status = 200 if self.path in pages else 404
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class PrssiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path=None):
        profile = {"routes": {"prssi": path}} if path else {}
        routes = [] if path else [{"method": "GET", "path": "/static/app.css"}]
        return Context(self.base, profile=profile, routes=routes,
                       opener=urllib.request.urlopen)

    def test_a_relative_import_is_a_candidate(self):
        results = module.run(self.context("/static/app.css"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("relative=1", results[0].evidence)

    def test_an_absolute_import_is_negative(self):
        results = module.run(self.context("/static/abs.css"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_no_import_is_negative(self):
        results = module.run(self.context("/static/plain.css"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_discovered_stylesheet_route_is_used(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)

    def test_no_stylesheet_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")

    def test_a_non_css_answer_is_negative(self):
        results = module.run(self.context("/page"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)


if __name__ == "__main__":
    unittest.main()
