"""JSONP: a reflected callback, a fixed one, and a JavaScript non-wrapper."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import jsonp_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path, _, query = self.path.partition("?")
        callback = ""
        for part in query.split("&"):
            if part.startswith("callback="):
                callback = part.split("=", 1)[1]
        status, body, ctype = 200, '{"users":[]}', "application/json"
        if path == "/api/jsonp" and callback:
            body, ctype = f'{callback}({{"users":[]}});', "application/javascript"
        elif path == "/api/fixed" and callback:
            body, ctype = 'handle({"users":[]});', "application/javascript"
        elif path == "/api/js" and callback:
            body, ctype = "var data = {};", "application/javascript"
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class JsonpTests(unittest.TestCase):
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
        ctx = Context(self.base, profile={"routes": {"jsonp": path}},
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_a_reflected_callback_is_confirmed(self):
        result = self.verdict("/api/jsonp")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("callback", result.evidence)

    def test_a_fixed_wrapper_is_a_candidate(self):
        result = self.verdict("/api/fixed")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("handle", result.evidence)

    def test_javascript_without_reflection_is_inconclusive(self):
        result = self.verdict("/api/js")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, routes=[], opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
