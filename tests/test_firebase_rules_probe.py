"""Firebase rules: a shallow read that succeeds is the proof; a denial is not."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import firebase_rules_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "open"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "open":
            status, body = 200, '{"users":true,"orders":true}'
        elif Handler.mode == "denied":
            status, body = 401, '{"error":"Permission denied"}'
        else:
            status, body = 200, "<html>not a database</html>"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class FirebaseRulesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode, firebase_url=None):
        Handler.mode = mode
        profile = {"settings": {"firebase_url": firebase_url or self.base}}
        return module.run(Context(self.base, profile=profile,
                                  opener=urllib.request.urlopen))[0]

    def test_an_open_database_is_confirmed(self):
        result = self._run("open")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw["keys"], ["users", "orders"])

    def test_a_denied_read_is_negative(self):
        self.assertEqual(self._run("denied").verdict, "negative")

    def test_a_non_json_answer_is_inconclusive(self):
        self.assertEqual(self._run("html").verdict, "inconclusive")

    def test_a_non_firebase_host_is_blocked(self):
        ctx = Context("http://example.test/", opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
