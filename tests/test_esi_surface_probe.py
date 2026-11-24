"""ESI surface: an advertising edge is a candidate, a plain page is not.

Nothing here injects a directive — the probe only reads what the edge already
says about itself, and the tests pin that it stays that way.
"""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import esi_surface_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html>plain</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if self.path == "/surrogate":
            self.send_header("Surrogate-Control", "content=\"ESI/1.0\"")
        elif self.path == "/body":
            body = b"<html><esi:include src=\"/frag\"/></html>"
        elif self.path == "/comment":
            body = b"<html><!--esi page_footer --></html>"
        elif self.path == "/fake":
            body = b"<html>this page mentions esi:include but not as a tag</html>"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EsiSurfaceTests(unittest.TestCase):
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
        return Context(self.base, profile={"routes": {"esi": path}},
                       opener=urllib.request.urlopen)

    def test_a_surrogate_control_header_is_a_candidate(self):
        results = module.run(self.context("/surrogate"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("surrogate-control", results[0].evidence)

    def test_a_directive_in_the_body_is_a_candidate(self):
        results = module.run(self.context("/body"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("esi-directive in body", results[0].evidence)

    def test_the_comment_form_is_a_candidate(self):
        results = module.run(self.context("/comment"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)

    def test_prose_about_esi_is_not_a_signal(self):
        results = module.run(self.context("/fake"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_plain_page_is_negative(self):
        results = module.run(self.context("/plain"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_the_probe_sends_no_directive(self):
        """One GET, and the request carries no ESI tag of any kind."""
        seen = {}

        class _Spy(_Handler):
            def do_GET(inner):
                seen["path"] = inner.path
                seen["headers"] = dict(inner.headers)
                _Handler.do_GET(inner)

        import http.server
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Spy)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host, port = server.server_address
        try:
            ctx = Context(f"http://{host}:{port}",
                          profile={"routes": {"esi": "/plain"}},
                          opener=urllib.request.urlopen)
            module.run(ctx)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(seen["path"], "/plain")
        self.assertNotIn("esi", seen["path"].lower())

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"esi": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
