"""Numeric bounds: an accepted negative, a rejected range, a bad baseline."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import numeric_bounds_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path, _, query = self.path.partition("?")
        value = "1"
        for part in query.split("&"):
            if part.startswith("quantity="):
                value = part.split("=", 1)[1]
        status, body = 200, ""
        if path == "/loose":
            status, body = 200, f"total={value}"
        elif path == "/strict":
            try:
                ok = 1 <= int(value) <= 99
            except ValueError:
                ok = False
            status, body = (200, f"total={value}") if ok else (400, "bad quantity")
        elif path == "/broken":
            status, body = 400, "nope"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class NumericBoundsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base,
                      profile={"routes": {"numeric_bounds":
                                          {"path": path, "param": "quantity"}}},
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_an_accepted_negative_is_a_candidate(self):
        result = self.verdict("/loose")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("quantity=", result.evidence)

    def test_a_strict_range_is_negative(self):
        result = self.verdict("/strict")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_rejected_baseline_is_inconclusive(self):
        result = self.verdict("/broken")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_without_a_route_it_refuses(self):
        ctx = Context(self.base, routes=[], opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
