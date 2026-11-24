"""URL secrets: the parameter name is the finding, never the value."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import url_secret_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "leaky"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "leaky":
            body = '<html><a href="/dl?token=abc123">x</a><img src="/i.png?a=1"></html>'
        else:
            body = '<html><a href="/about">x</a></html>'
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class UrlSecretTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_a_token_link_is_a_candidate(self):
        result = self._run("leaky")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("/dl?token=", result.raw["params"][0])
        self.assertNotIn("abc123", result.evidence)

    def test_a_clean_page_is_negative(self):
        self.assertEqual(self._run("clean").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
