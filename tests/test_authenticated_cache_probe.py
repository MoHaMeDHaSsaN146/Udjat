"""Five authenticated pages: private, shareable, silent, revalidated, denied.

The shareable one and the silent one are candidates; the private and
revalidated ones are negative.  A redirect to login must be ``blocked`` — a
denial says nothing about caching, and judging it would turn every expired
session into a finding.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import authenticated_cache_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        cookie = self.headers.get("Cookie") or ""
        if "session=ok" not in cookie:
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        headers = {}
        if path == "/account":
            headers["Cache-Control"] = "no-store"
        elif path == "/orders":
            headers["Cache-Control"] = "public, max-age=600"
        elif path == "/billing":
            headers["Cache-Control"] = "max-age=0, must-revalidate"
        elif path == "/profile":
            pass
        body = b"<html><body>account page</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class AuthenticatedCacheTests(unittest.TestCase):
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

    def verdict(self, path, cookie="session=ok"):
        ctx = Context(self.base,
                      profile={"routes": {"authenticated_cache": path}},
                      headers={"Cookie": cookie} if cookie else {},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_no_store_is_negative(self):
        result = self.verdict("/account")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("no-store", result.evidence)

    def test_public_is_a_candidate(self):
        result = self.verdict("/orders")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("public", result.evidence)

    def test_no_directive_is_a_candidate(self):
        result = self.verdict("/profile")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("no cache directive", result.title)

    def test_max_age_zero_is_negative(self):
        result = self.verdict("/billing")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("revalidated", result.title)

    def test_a_login_redirect_is_blocked(self):
        result = self.verdict("/account", cookie="")
        self.assertEqual(result.verdict, "blocked", result.evidence)
        self.assertIn("does not reach", result.title)

    def test_no_route_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
