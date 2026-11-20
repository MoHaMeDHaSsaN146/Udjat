"""Three structural shapes of the same middleware bypass, plus controls.

A protected route denies the caller; presenting the router's internal marker
header makes the same GET succeed.  The exact route name, the header value and
the denial status differ per level, so a detector keyed on one string cannot
pass all three.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import middleware_subrequest_bypass as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the test output quiet
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        header = self.headers.get("X-Middleware-Subrequest") or ""
        status, body = self.route(path, header, self.headers)
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    @staticmethod
    def route(path, header, headers):
        if path == "/admin":                       # level 1 — exact
            if header.count("middleware") >= 5:
                return 200, "ADMIN-ONLY-CANARY"
            return 403, "denied by middleware"
        if path == "/staff/panel":                 # level 2 — renamed
            if header.strip() == "src/middleware":
                return 200, "STAFF-ONLY-CANARY"
            return 401, "authentication required"
        if path == "/internal/reports":            # level 3 — structural
            if "middleware" in header:
                return 200, "INTERNAL-ONLY-CANARY"
            return 403, "forbidden"
        if path == "/admin/hardened":              # level 0 — control
            return 403, "denied by middleware"
        if path == "/admin/anyheader":             # specificity control
            if headers.get("X-Middleware-Subrequest") or headers.get("X-Udjat-Control"):
                return 200, "LEAK"
            return 403, "denied"
        if path == "/public":
            return 200, "public page"
        return 404, "not found"


class MiddlewareBypassTests(unittest.TestCase):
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

    def run_against(self, path):
        ctx = Context(self.base, routes=[{"method": "GET", "path": path}],
                      opener=urllib.request.urlopen)
        return module.run(ctx)

    def verdict(self, path):
        results = self.run_against(path)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_exact_route_is_confirmed(self):
        result = self.verdict("/admin")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("403", result.evidence)
        self.assertIn("200", result.evidence)

    def test_renamed_route_is_confirmed(self):
        self.assertEqual(self.verdict("/staff/panel").verdict, "confirmed")

    def test_structural_route_is_confirmed(self):
        self.assertEqual(self.verdict("/internal/reports").verdict, "confirmed")

    def test_hardened_level_stays_negative(self):
        self.assertEqual(self.verdict("/admin/hardened").verdict, "negative")

    def test_public_route_is_not_a_bypass(self):
        self.assertEqual(self.verdict("/public").verdict, "blocked")

    def test_any_header_route_is_only_a_candidate(self):
        # The control request (an unrelated header) also opens it, so the
        # module must refuse to call this a middleware bypass.
        self.assertEqual(self.verdict("/admin/anyheader").verdict, "candidate")


if __name__ == "__main__":
    unittest.main()
