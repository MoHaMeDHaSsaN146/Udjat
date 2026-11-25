"""ETag: the inode triple is the finding; a hex ETag is not."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import etag_inode_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "apache"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        if Handler.mode == "apache":
            self.send_header("ETag", '"1234-5678-1699999999"')
        elif Handler.mode == "nginx":
            self.send_header("ETag", '"5f8a-6b2c"')
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class EtagTests(unittest.TestCase):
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

    def test_an_apache_triple_is_a_candidate(self):
        result = self._run("apache")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["inode"], "1234")

    def test_a_hex_etag_is_negative(self):
        self.assertEqual(self._run("nginx").verdict, "negative")

    def test_no_etag_is_negative(self):
        self.assertEqual(self._run("none").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
