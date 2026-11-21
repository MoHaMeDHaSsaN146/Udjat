"""Three quote surfaces: a negative total, a rejection, and a flat total."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import negative_quantity_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        raw = urllib.parse.parse_qs(parts.query,
                                    keep_blank_values=True).get("quantity", ["1"])[0]
        try:
            quantity = int(raw)
        except ValueError:
            quantity = 1
        if parts.path == "/reject" and quantity < 0:
            body = b'{"error":"invalid quantity"}'
            self.send_response(400)
        else:
            total = 10 * quantity if parts.path != "/flat" else 10
            body = ('{"total": %d}' % total).encode()
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class NegativeQuantityTests(unittest.TestCase):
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
                      profile={"routes": {"quote":
                                          {"path": path, "param": "quantity"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_negative_total_is_a_candidate(self):
        result = self.verdict("/quote")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("delta=-20", result.evidence)

    def test_a_rejected_quantity_is_negative(self):
        result = self.verdict("/reject")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("rejected", result.title)

    def test_a_flat_total_is_negative(self):
        result = self.verdict("/flat")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_declared_quote_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/cart"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("does not guess", results[0].title)


if __name__ == "__main__":
    unittest.main()
