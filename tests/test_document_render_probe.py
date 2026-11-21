"""Four document renderers: raw, escaping, stripping, and one that hides text.

Only the raw one is a candidate.  The stripping renderer is the case that
matters most: the tag is gone and the text remains, which looks like success
until you notice a sanitizer produces the same output.
"""
from __future__ import annotations

import html
import http.server
import re
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import document_render_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("q", [""])[0]
        content_type = "text/html"
        if parts.path == "/export":
            body = f"<html><body><p>{value}</p></body></html>"
        elif parts.path == "/safe":
            body = f"<html><body><p>{html.escape(value)}</p></body></html>"
        elif parts.path == "/strip":
            body = f"<html><body><p>{re.sub(r'<[^>]+>', '', value)}</p></body></html>"
        elif parts.path == "/binary":
            body = "%PDF-1.4 binary document with no plain text"
            content_type = "application/pdf"
        else:
            body = "nothing"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class DocumentRenderTests(unittest.TestCase):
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
                      profile={"routes": {"document_render":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_raw_renderer_is_a_candidate(self):
        result = self.verdict("/export")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("raw=True", result.evidence)

    def test_an_escaping_renderer_is_negative(self):
        result = self.verdict("/safe")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("escaped=True", result.evidence)

    def test_a_stripping_renderer_is_inconclusive(self):
        result = self.verdict("/strip")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_a_binary_document_without_the_marker_is_inconclusive(self):
        result = self.verdict("/binary")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)
        self.assertIn("does not appear", result.title)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
