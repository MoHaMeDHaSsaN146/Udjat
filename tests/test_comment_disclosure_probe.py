"""Comments: only the sensitive ones are reported, and the text is truncated."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import comment_disclosure_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "leaky"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "leaky":
            body = "<html><!-- TODO: remove staging admin /admin-old --><body>ok</body></html>"
        elif Handler.mode == "clean":
            body = "<html><!-- layout: two columns --><body>ok</body></html>"
        else:
            body = "<html><body>ok</body></html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class CommentTests(unittest.TestCase):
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

    def test_a_sensitive_comment_is_a_candidate(self):
        result = self._run("leaky")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("staging", result.evidence.lower())

    def test_a_layout_comment_is_negative(self):
        self.assertEqual(self._run("clean").verdict, "negative")

    def test_no_comments_is_negative(self):
        self.assertEqual(self._run("empty").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
