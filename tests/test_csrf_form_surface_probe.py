"""The CSRF surface is the form's structure, read once and never submitted."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import csrf_form_surface_probe as module
from app.capabilities.base import Context

_GUARDED = """<html><body>
<form method="post" action="/account/email">
  <input type="hidden" name="csrf_token" value="abc123">
  <input name="email">
</form></body></html>"""

_BARE = """<html><body>
<form method="post" action="/account/password">
  <input name="password">
</form></body></html>"""

_GET_ONLY = """<html><body><form action="/search">
  <input name="q"></form></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        pages = {"/guarded": _GUARDED, "/bare": _BARE, "/search": _GET_ONLY}
        body = pages.get(self.path.split("?")[0], "<html>nothing</html>")
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        if self.path.startswith("/guarded"):
            self.send_header("Set-Cookie", "sid=deadbeef; path=/; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(raw)


class CsrfFormSurfaceTests(unittest.TestCase):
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
        return Context(self.base, profile={"routes": {"csrf": path}},
                       opener=urllib.request.urlopen)

    def test_a_post_form_without_a_token_is_a_candidate(self):
        result = module.run(self.context("/bare"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["without_token"], 1)

    def test_a_guarded_form_is_negative(self):
        result = module.run(self.context("/guarded"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertEqual(result.raw["without_token"], 0)

    def test_samesite_lax_is_reported_as_the_mitigation(self):
        result = module.run(self.context("/guarded"))[0]
        self.assertIn("same_site=lax", result.evidence)

    def test_a_page_with_only_a_get_form_is_negative(self):
        result = module.run(self.context("/search"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("no state-changing form", result.title)

    def test_exactly_one_request_is_sent(self):
        ctx = self.context("/bare")
        module.run(ctx)
        self.assertEqual(ctx.requests, 1)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1", profile={"routes": {"csrf": "/"}},
                      timeout=1, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
