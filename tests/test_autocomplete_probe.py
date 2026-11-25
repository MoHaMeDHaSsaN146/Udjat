"""Autocomplete: only password inputs without the attribute are reported."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import autocomplete_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "bare"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "bare":
            body = '<html><input type="password" name="pw"></html>'
        else:
            body = '<html><input type="password" autocomplete="new-password"></html>'
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class AutocompleteTests(unittest.TestCase):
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

    def test_a_bare_password_input_is_a_candidate(self):
        result = self._run("bare")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["count"], 1)

    def test_an_off_attribute_is_negative(self):
        self.assertEqual(self._run("off").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
