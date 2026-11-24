"""Methods surface: WebDAV, a write-method list, a read-only route, silence."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import http_methods_surface_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the test output quiet
        pass

    def do_OPTIONS(self):
        path = self.path
        if path == "/dav":
            self.send_response(200)
            self.send_header("Allow", "OPTIONS, GET, PROPFIND")
            self.send_header("DAV", "1")
        elif path == "/write":
            self.send_response(200)
            self.send_header("Allow", "GET, HEAD, POST, PUT, DELETE")
        elif path == "/read":
            self.send_response(200)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
        elif path == "/silent":
            self.send_response(405)
            self.send_header("Content-Length", "0")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class MethodsSurfaceTests(unittest.TestCase):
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

    def context(self, path):
        return Context(self.base, profile={"routes": {"methods": path}},
                       opener=urllib.request.urlopen)

    def test_webdav_is_a_candidate(self):
        results = module.run(self.context("/dav"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("WebDAV", results[0].title)
        self.assertIn("dav=1", results[0].evidence)

    def test_write_methods_are_a_candidate(self):
        results = module.run(self.context("/write"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("write methods", results[0].title)

    def test_read_methods_are_negative(self):
        results = module.run(self.context("/read"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_405_without_allow_is_inconclusive(self):
        results = module.run(self.context("/silent"))
        self.assertEqual(results[0].verdict, "inconclusive", results[0].evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"methods": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
