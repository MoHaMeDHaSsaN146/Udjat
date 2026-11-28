"""Frame protection: no header, DENY, frame-ancestors, and the legacy form."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import frame_protection_probe as module
from app.capabilities.base import Context


def _handler(headers: dict):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802 - http.server contract
            body = b"<html><body>login</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _serve(headers) -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(headers))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


class FrameProtectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        cls.bare, cls.bare_base = _serve({})
        cls.servers.append(cls.bare)
        cls.deny, cls.deny_base = _serve({"X-Frame-Options": "DENY"})
        cls.servers.append(cls.deny)
        cls.csp, cls.csp_base = _serve({"Content-Security-Policy": "frame-ancestors 'none'"})
        cls.servers.append(cls.csp)
        cls.legacy, cls.legacy_base = _serve({"X-Frame-Options": "ALLOW-FROM https://x.example"})
        cls.servers.append(cls.legacy)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def verdict(self, base):
        ctx = Context(base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_page_without_a_policy_is_a_candidate(self):
        result = self.verdict(self.bare_base)
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_deny_is_negative(self):
        result = self.verdict(self.deny_base)
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_frame_ancestors_is_negative(self):
        result = self.verdict(self.csp_base)
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_allow_from_is_only_a_candidate(self):
        result = self.verdict(self.legacy_base)
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("ALLOW-FROM", result.evidence.upper())


if __name__ == "__main__":
    unittest.main()
