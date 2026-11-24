"""WSTG 06/12: a page that opens a window and sends no COOP."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import security_headers_probe as module
from app.capabilities.base import Context

_ALL = {"X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'"}
_POPUP_PAGE = b"<html><body><a target=\"_blank\" href=\"/x\">x</a></body></html>"
_PLAIN_PAGE = b"<html><body><p>hello</p></body></html>"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = _POPUP_PAGE if self.path.startswith("/popup") else _PLAIN_PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        for name, value in _ALL.items():
            self.send_header(name, value)
        if self.path.startswith("/coop"):
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class IsolationHeaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path):
        return Context(self.base + path, opener=urllib.request.urlopen)

    def test_a_popup_without_coop_is_reported(self):
        results = module.run(self.context("/popup"))
        titles = [r.title for r in results]
        self.assertTrue(any("Cross-Origin-Opener-Policy" in t for t in titles), titles)
        coop = [r for r in results if "Cross-Origin-Opener-Policy" in r.title][0]
        self.assertEqual(coop.verdict, "candidate")
        self.assertIn("cross-origin-embedder-policy", coop.raw["also_absent"])

    def test_a_popup_with_coop_is_silent(self):
        results = module.run(self.context("/coop"))
        self.assertFalse([r for r in results if "Opener-Policy" in r.title])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].verdict, "negative")

    def test_a_page_without_a_popup_is_silent(self):
        results = module.run(self.context("/plain"))
        self.assertFalse([r for r in results if "Opener-Policy" in r.title])


if __name__ == "__main__":
    unittest.main()
