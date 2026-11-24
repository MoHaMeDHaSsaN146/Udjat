"""Security headers: the finding is the missing name, not the page."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import security_headers_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "bare"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if Handler.mode == "hardened":
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'")
        raw = b"<html><body>ok</body></html>"
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class SecurityHeadersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_a_bare_page_is_a_candidate(self):
        result = self._run("bare")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("x-content-type-options", result.raw["missing"])

    def test_a_hardened_page_is_negative(self):
        self.assertEqual(self._run("hardened").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
