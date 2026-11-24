"""Email header injection: reflection is the oracle, never a sent message."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import email_header_injection_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "echo"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        raw = self.path
        if Handler.mode == "echo" and ("%0d%0a" in raw.lower() or "%0a" in raw.lower()):
            status, body = 200, "Preview: To: x, Bcc: udjat-canary@example.test"
        else:
            status, body = 200, "Preview: To: udjat@example.test"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class EmailHeaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/invite?email=x"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_a_reflected_header_is_a_candidate(self):
        result = self._run("echo")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("crlf-bcc", result.raw["hits"])

    def test_a_sanitised_parameter_is_negative(self):
        self.assertEqual(self._run("clean").verdict, "negative")

    def test_no_email_parameter_is_blocked(self):
        ctx = Context("http://127.0.0.1:9/", opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
