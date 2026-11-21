"""Four JSON surfaces: bare, prefixed, nosniff, and not JSON."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import xssi_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        headers = {"Content-Type": "application/json"}
        if path == "/api/bare":
            body = '{"users":[{"name":"a"}]}'
        elif path == "/api/prefixed":
            body = ")]}'\n{\"users\":[]}"
        elif path == "/api/nosniff":
            body = '{"users":[]}'
            headers["X-Content-Type-Options"] = "nosniff"
        elif path == "/api/html":
            body = "<html>{}</html>"
            headers["Content-Type"] = "text/html"
        else:
            body = ""
        raw = body.encode("utf-8")
        self.send_response(200)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class XssiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base,
                      profile={"routes": {"xssi": path}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_bare_json_document_is_a_candidate(self):
        result = self.verdict("/api/bare")
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_prefix_is_negative(self):
        result = self.verdict("/api/prefixed")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("prefix", result.title)

    def test_nosniff_is_negative(self):
        result = self.verdict("/api/nosniff")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("nosniff", result.title)

    def test_html_is_negative(self):
        result = self.verdict("/api/html")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
