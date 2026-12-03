"""An edge that forwards h2c upgrades, one that does not, and one that lets
every control through.

``/always`` answers anything with the upgrade headers, including a path that
does not exist: that is the shape of a front-end that is simply open, so the
probe must stay ``candidate`` rather than claim a bypass.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import h2c_smuggling_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _h2c(self) -> bool:
        upgrade = str(self.headers.get("Upgrade") or "").lower()
        connection = str(self.headers.get("Connection") or "").lower()
        return upgrade == "h2c" and "upgrade" in connection

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?")[0]
        if path == "/always":
            status, body = 200, "open"
        elif path.startswith("/control-fail"):
            status, body = (200, "open") if self._h2c() else (403, "forbidden")
        elif path == "/admin":
            if self._h2c():
                status, body = 200, "internal console"
            else:
                status, body = 403, "forbidden"
        else:
            status, body = 404, "not found"
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class H2cSmugglingTests(unittest.TestCase):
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

    def verdict(self, path="/admin"):
        ctx = Context(self.base, profile={"routes": {"h2c": path}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_forwarding_edge_is_confirmed(self):
        result = self.verdict()
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw["baseline"], 403)
        self.assertEqual(result.raw["upgrade"], 200)
        self.assertEqual(result.raw["missing"], 404)
        self.assertEqual(result.raw["recheck"], 403)

    def test_an_unprotected_route_is_negative(self):
        result = self.verdict("/always")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("does not deny", result.title)

    def test_a_control_that_does_not_hold_stays_candidate(self):
        # /control-fail answers the upgrade on the missing path too, so the
        # specificity control cannot clear it.
        result = self.verdict("/control-fail")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["baseline"], 403)
        self.assertEqual(result.raw["missing"], 200)

    def test_no_protected_route_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("No protected route", results[0].title)


if __name__ == "__main__":
    unittest.main()
