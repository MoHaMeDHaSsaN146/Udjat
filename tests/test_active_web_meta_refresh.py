"""Regression: open redirect must see an HTML meta refresh, not only 3xx.

Level 3 of the levels3 lab answers ``/out?url=...`` with 200 plus
``<meta http-equiv="refresh">``.  A detector that only reads a Location
header reports "not detected" on a real open redirect, so these tests pin the
meta-refresh transport and the same-origin negative with a local fixture.
"""
from __future__ import annotations

import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import active_web


class _Handler(BaseHTTPRequestHandler):
    same_origin = False

    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/out":
            target = urllib.parse.parse_qs(parsed.query).get("url", [""])[0]
            if self.same_origin:
                host, port = self.server.server_address[:2]
                target = f"http://{host}:{port}/landing"
            body = (
                '<html><head><meta http-equiv="refresh" '
                f'content="0;url={target}"></head>'
                "<body>redirecting</body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class MetaRefreshRedirectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.same_origin = False

    def test_meta_refresh_to_an_external_host_confirms(self):
        result = active_web.run(None, self.base, checks=["redirect"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["check"], "open_redirect")
        self.assertEqual(finding["status"], 200)
        self.assertIn("meta refresh to host 'example.org'", finding["evidence"])
        self.assertNotIn("<html", finding["evidence"])

    def test_same_origin_meta_refresh_is_not_a_finding(self):
        _Handler.same_origin = True
        result = active_web.run(None, self.base, checks=["redirect"])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["runs"][0]["status"], "clean")


if __name__ == "__main__":
    unittest.main()