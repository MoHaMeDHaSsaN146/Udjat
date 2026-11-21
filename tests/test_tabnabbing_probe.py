"""Links that open a new tab: unprotected, protected, internal, none."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import tabnabbing_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        body = "<html><body>"
        if path == "/vulnerable":
            body += "<a href='https://other.example/x' target='_blank'>x</a>"
        elif path == "/protected":
            body += ("<a href='https://other.example/x' target='_blank' "
                     "rel='noopener noreferrer'>x</a>")
        elif path == "/noreferrer":
            body += "<a href='https://other.example/x' target='_blank' rel='noreferrer'>x</a>"
        elif path == "/internal":
            body += "<a href='/local' target='_blank'>x</a>"
        body += "</body></html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TabnabbingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base, profile={"routes": {"tabnabbing": path}},
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_an_unprotected_external_link_is_confirmed(self):
        result = self.verdict("/vulnerable")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("opener", result.title.lower())

    def test_noopener_is_negative(self):
        result = self.verdict("/protected")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_noreferrer_is_negative(self):
        result = self.verdict("/noreferrer")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_an_internal_blank_link_is_not_a_finding(self):
        result = self.verdict("/internal")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_page_without_blank_links_is_inconclusive(self):
        result = self.verdict("/plain")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)


if __name__ == "__main__":
    unittest.main()
