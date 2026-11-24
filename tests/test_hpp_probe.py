"""HTTP parameter pollution: concatenation is a candidate, last-wins is not.

The fixture answers with the values it actually received, so the probe's two
markers can only both appear when the server joined the repeated parameter.
"""
from __future__ import annotations

import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import hpp_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        values = urllib.parse.parse_qs(parsed.query).get("q", [])
        if self.path.startswith("/join"):
            body = "<html>you searched: %s</html>" % ",".join(values)
        elif self.path.startswith("/last"):
            body = "<html>you searched: %s</html>" % (values[-1] if values else "")
        elif self.path.startswith("/first"):
            body = "<html>you searched: %s</html>" % (values[0] if values else "")
        else:
            body = "<html>no echo here</html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class HppTests(unittest.TestCase):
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
        return Context(self.base, profile={"routes": {"hpp": path}},
                       opener=urllib.request.urlopen)

    def test_concatenation_is_a_candidate(self):
        results = module.run(self.context("/join"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertEqual(results[0].raw["shape"], "concatenated")

    def test_last_value_wins_is_negative(self):
        results = module.run(self.context("/last"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertEqual(results[0].raw["kept"], "second")

    def test_first_value_wins_is_negative(self):
        results = module.run(self.context("/first"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertEqual(results[0].raw["kept"], "first")

    def test_a_page_without_reflection_is_negative(self):
        results = module.run(self.context("/plain"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("does not echo", results[0].title)

    def test_only_two_requests_are_sent(self):
        ctx = self.context("/join")
        module.run(ctx)
        self.assertEqual(ctx.requests, 2)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"hpp": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
