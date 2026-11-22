"""CSP: unsafe-inline plus a wildcard, a nonce policy, and an absent header."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import csp_weakness_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server contract
        policies = {
            "/weak": ("default-src 'self'; script-src 'self' 'unsafe-inline' *; "
                      "object-src 'none'"),
            "/eval": ("default-src 'none'; script-src 'nonce-abc123' "
                      "'unsafe-eval'; base-uri 'none'"),
            "/strong": ("default-src 'none'; script-src 'nonce-abc123'; "
                        "base-uri 'none'; object-src 'none'"),
            "/base": ("default-src 'none'; script-src 'nonce-abc123'; "
                      "object-src 'none'"),
            "/report": ("default-src 'none'; script-src 'nonce-abc123'; "
                        "base-uri 'none'; object-src 'none'"),
        }
        if self.path == "/none":
            self._send({})
            return
        if self.path not in policies:
            self._send({}, 404)
            return
        headers = {"Content-Security-Policy": policies[self.path]}
        if self.path == "/report":
            headers = {"Content-Security-Policy-Report-Only":
                       "script-src 'unsafe-inline' *"}
        self._send(headers)

    def _send(self, headers, status=200):
        body = b"<html>page</html>"
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class CspWeaknessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, path):
        return Context(self.base, profile={"routes": {"csp": path}},
                       opener=urllib.request.urlopen)

    def test_unsafe_inline_and_wildcard_is_a_candidate(self):
        result = module.run(self._ctx("/weak"))[0]
        self.assertEqual(result.verdict, "candidate", result.as_dict())
        self.assertEqual(len(result.raw["weaknesses"]), 2)

    def test_unsafe_eval_alone_is_a_candidate(self):
        result = module.run(self._ctx("/eval"))[0]
        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(any("unsafe-eval" in item
                            for item in result.raw["weaknesses"]))

    def test_nonce_policy_with_base_uri_is_negative(self):
        result = module.run(self._ctx("/strong"))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())

    def test_nonce_policy_without_base_uri_is_a_candidate(self):
        result = module.run(self._ctx("/base"))[0]
        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(any("base-uri" in item
                            for item in result.raw["weaknesses"]))

    def test_absent_header_is_negative_not_a_bypass(self):
        result = module.run(self._ctx("/none"))[0]
        self.assertEqual(result.verdict, "negative")
        self.assertIn("no enforced", result.title)

    def test_report_only_is_not_counted_as_protection(self):
        result = module.run(self._ctx("/report"))[0]
        self.assertEqual(result.verdict, "negative")
        self.assertIn("Report-Only", result.evidence)


if __name__ == "__main__":
    unittest.main()
