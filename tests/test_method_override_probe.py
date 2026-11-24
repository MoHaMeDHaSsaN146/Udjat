"""A header that changes the applied method is the finding."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import method_override_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self):
        override = (self.headers.get("X-HTTP-Method-Override") or "").upper()
        if self.path.startswith("/override") and override == "DELETE":
            body, status = b"<html>deleted</html>", 200
        elif self.command == "DELETE":
            body, status = b"<html>method not allowed</html>", 405
        else:
            body, status = b"<html>read only</html>", 200
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer
    do_DELETE = _answer


class MethodOverrideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path):
        return Context(self.base, profile={"routes": {"method_override": path}},
                       opener=urllib.request.urlopen)

    def test_an_override_that_changes_the_body_is_a_candidate(self):
        result = module.run(self.context("/override"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["header"], "X-HTTP-Method-Override")

    def test_a_route_that_ignores_the_header_is_negative(self):
        result = module.run(self.context("/plain"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_get_and_delete_are_sent_before_the_overrides(self):
        ctx = self.context("/override")
        module.run(ctx)
        self.assertEqual(ctx.requests, 2 + len(module.HEADERS))

    def test_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"method_override": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
