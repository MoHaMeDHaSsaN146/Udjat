"""A single-byte store, its escaped variant, and a page that only looks like one.

``/silent`` contains the low bytes (``<``, ``>``, ``&``) in unrelated text: a
detector that searched for the byte without the unique frame would call it a
finding.  The probe must stay inconclusive there.
"""
from __future__ import annotations

import html
import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import unicode_overflow_probe as module
from app.capabilities.base import Context


def _low_bytes(value: str) -> str:
    return "".join(chr(ord(char) % 256) for char in value)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("q", [""])[0]
        if parts.path == "/trunc":
            body = _low_bytes(value)
        elif parts.path == "/escape":
            body = html.escape(_low_bytes(value))
        elif parts.path == "/echo":
            body = value
        else:
            body = "a < b > c & d are ordinary characters here"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class UnicodeOverflowTests(unittest.TestCase):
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
                      profile={"routes": {"unicode_overflow":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_single_byte_store_is_a_candidate(self):
        result = self.verdict("/trunc")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("truncated", result.evidence)
        self.assertTrue(result.raw.get("truncated"))

    def test_an_html_escaped_truncation_is_the_same_observation(self):
        result = self.verdict("/escape")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertTrue(result.raw.get("escaped"))

    def test_a_verbatim_echo_is_negative(self):
        result = self.verdict("/echo")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("byte-identical", result.title)

    def test_low_bytes_in_the_page_are_not_a_finding(self):
        result = self.verdict("/silent")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_parameter_is_blocked_not_negative(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("No query parameter", results[0].title)


if __name__ == "__main__":
    unittest.main()
