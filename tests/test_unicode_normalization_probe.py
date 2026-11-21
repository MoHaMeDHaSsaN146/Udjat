"""Normalizing and non-normalizing echoes, plus a page that only looks like one.

``/silent`` deliberately contains the plain equivalents (``fi``, ``<``, ``2``)
in unrelated text: a detector that searched for the equivalent without the
unique frame would call it a finding.  The probe must stay inconclusive there.
"""
from __future__ import annotations

import http.server
import threading
import unicodedata
import unittest
import urllib.parse
import urllib.request

from app.capabilities import unicode_normalization_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("q", [""])[0]
        if parts.path == "/echo":
            body = value
        elif parts.path == "/norm":
            body = unicodedata.normalize("NFKC", value)
        else:
            # Plain equivalents in unrelated text, no frame.
            body = "fi < 2 are ordinary characters here"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class UnicodeNormalizationTests(unittest.TestCase):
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
                      profile={"routes": {"unicode_normalization":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_an_nfkc_application_is_a_candidate(self):
        result = self.verdict("/norm")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("folded", result.evidence)
        self.assertTrue(result.raw.get("folded"))

    def test_a_verbatim_echo_is_negative(self):
        result = self.verdict("/echo")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("byte-identical", result.title)

    def test_plain_equivalents_in_the_page_are_not_a_finding(self):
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
