"""Mixed content: only an HTTPS page can mix, and the reference is the finding."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import mixed_content_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "mixed"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "mixed":
            body = '<html><script src="http://cdn.test/a.js"></script><form action="http://api.test/login"></form></html>'
        else:
            body = '<html><script src="https://cdn.test/a.js"></script></html>'
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class MixedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_an_http_page_is_blocked(self):
        result = module.run(Context(self.base, opener=urllib.request.urlopen))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("not served over HTTPS", result.title)

    def test_the_parser_finds_script_and_form(self):
        body = ('<script src="http://cdn.test/a.js"></script>'
                '<form action="http://api.test/login"></form>')
        hits = module._mixed(body)
        self.assertEqual(hits, [("script", "cdn.test"), ("form", "api.test")])

    def test_the_parser_ignores_https(self):
        self.assertEqual(module._mixed('<script src="https://cdn.test/a.js"></script>'), [])


if __name__ == "__main__":
    unittest.main()
