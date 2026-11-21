"""Three payment links: anonymous with data, session-bound, and expired."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import payment_link_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        has_session = "session=ok" in (self.headers.get("Cookie") or "")
        if path == "/pay/open":
            body = b"<html>Order 123 - total 42.00 EUR</html>"
            self.send_response(200)
        elif path == "/pay/bound":
            if has_session:
                body = b"<html>Order 123 - total 42.00 EUR</html>"
                self.send_response(200)
            else:
                body = b""
                self.send_response(302)
                self.send_header("Location", "/login")
        else:
            body = b"expired"
            self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class PaymentLinkTests(unittest.TestCase):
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
                      profile={"routes": {"payment_link": path}},
                      headers={"Cookie": "session=ok"},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_an_open_link_is_a_candidate(self):
        result = self.verdict("/pay/open")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("without a session", result.title)

    def test_a_bound_link_is_negative(self):
        result = self.verdict("/pay/bound")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("needs a session", result.title)

    def test_an_expired_link_is_blocked(self):
        result = self.verdict("/pay/expired")
        self.assertEqual(result.verdict, "blocked", result.evidence)

    def test_no_link_is_blocked(self):
        ctx = Context(self.base, profile={}, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
