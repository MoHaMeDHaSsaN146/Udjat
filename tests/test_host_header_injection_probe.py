"""Host header echo: reflected in the body, in Location, or nowhere.

The fixture builds its answer from the request's own Host header, which is the
exact behaviour the probe looks for.  A server that ignores the header must
produce a negative, and a header the fixture does not read must not be reported
as a hit just because it was sent.
"""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import host_header_injection_probe as module
from app.capabilities.base import Context


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The real transport reads the first hop's Location; the test must too.

    urllib follows a 302 by default, and the fixture's Location points at a
    host under .invalid, so following it turns the evidence into a DNS error.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect).open


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "")
        forwarded = self.headers.get("X-Forwarded-Host", "")
        body = b"<html>plain page</html>"
        location = None
        if self.path == "/echo-host":
            body = f"<html>reset link: http://{host}/reset</html>".encode()
        elif self.path == "/echo-forwarded":
            body = f"<html>reset link: http://{forwarded}/reset</html>".encode()
        elif self.path == "/redirect":
            location = f"http://{forwarded}/login"
        self.send_response(200 if not location else 302)
        self.send_header("Content-Type", "text/html")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HostHeaderInjectionTests(unittest.TestCase):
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
        return Context(self.base, profile={"routes": {"host_header": path}},
                       opener=_OPENER)

    def test_a_host_echo_in_the_body_is_a_candidate(self):
        results = module.run(self.context("/echo-host"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("body", results[0].evidence)

    def test_an_echo_of_a_forwarded_header_is_a_candidate(self):
        results = module.run(self.context("/echo-forwarded"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("X-Forwarded-Host", results[0].evidence)

    def test_an_echo_in_location_is_a_candidate(self):
        results = module.run(self.context("/redirect"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("location", results[0].evidence)

    def test_a_page_that_ignores_the_header_is_negative(self):
        results = module.run(self.context("/plain"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_the_canary_is_reserved_and_never_the_real_host(self):
        results = module.run(self.context("/echo-host"))
        self.assertTrue(results[0].raw["canary"].endswith(".invalid"))
        self.assertNotIn("127.0.0.1", results[0].raw["canary"])

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"host_header": "/"}}, timeout=1,
                      opener=_OPENER)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
