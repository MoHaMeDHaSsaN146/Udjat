"""A conversion that prints something is the finding; a literal echo is not."""
from __future__ import annotations

import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import format_string_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        query = urllib.parse.urlsplit(self.path).query
        value = urllib.parse.parse_qs(query).get("q", [""])[0]
        if self.path.startswith("/vuln"):
            body = "<p>result: %s</p>" % ("0xdeadbeefcafe" if "%" in value else value)
        elif self.path.startswith("/escaped"):
            body = "<p>result: %s</p>" % value.replace("<", "&lt;")
        elif self.path.startswith("/echo"):
            body = "<p>you sent: %s</p>" % value
        else:
            body = "<p>nothing</p>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class FormatStringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path):
        return Context(self.base, profile={"routes": {"format": path}},
                       opener=urllib.request.urlopen)

    def test_a_leaked_word_is_a_candidate(self):
        result = module.run(self.context("/vuln"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertGreaterEqual(result.raw["hex_words"], 1)

    def test_an_escaped_value_is_negative(self):
        result = module.run(self.context("/escaped"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_reflecting_page_without_hex_is_negative(self):
        result = module.run(self.context("/echo"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_two_requests_only(self):
        ctx = self.context("/vuln")
        module.run(ctx)
        self.assertEqual(ctx.requests, 2)

    def test_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1", profile={"routes": {"format": "/"}},
                      timeout=1, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
