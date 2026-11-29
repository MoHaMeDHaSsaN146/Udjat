"""XSLT injection: the processor reports itself, and an escaped control."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import xslt_injection_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        value = (query.get("sheet") or [""])[0]
        if self.path.startswith("/escape"):
            body, status = value.replace("<", "&lt;"), 200
        elif "system-property" in value and "xsl:vendor" in value:
            body, status = "libxslt 1.1.35", 200
        else:
            body, status = "<empty/>", 200
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class XsltInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, prefix=""):
        profile = {"routes": {"xslt": {"path": f"{prefix}/transform",
                                       "param": "sheet"}}}
        return module.run(Context(self.base, profile=profile,
                                  opener=urllib.request.urlopen))[0]

    def test_a_reporting_processor_confirms(self):
        result = self.verdict()
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("libxslt", result.evidence.lower())

    def test_an_escaped_stylesheet_is_negative(self):
        result = self.verdict("/escape")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_without_a_route_it_refuses(self):
        result = module.run(Context(self.base,
                                    opener=urllib.request.urlopen))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("xslt", result.evidence.lower())


if __name__ == "__main__":
    unittest.main()
