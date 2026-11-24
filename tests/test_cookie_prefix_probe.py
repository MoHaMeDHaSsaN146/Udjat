"""Cookie prefix rules: a conforming ``__Host-`` cookie is not a finding, and a
second cookie must never vanish behind the first.

Each fixture serves two ``Set-Cookie`` headers so the transport's collapsed
`headers` dict cannot hide the cookie that breaks a rule — that is the exact
silent blind spot the probe exists to avoid.
"""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import cookie_prefix_probe as module
from app.capabilities.base import Context

_COOKIES = {
    "/good": ["__Host-sid=abc123; Path=/; Secure; HttpOnly"],
    "/baddomain": ["__Host-sid=abc123; Path=/; Secure; Domain=example.org"],
    "/nopath": ["__Host-sid=abc123; Secure"],
    "/nosecure": ["__Secure-sid=abc123; Path=/"],
    "/plain": ["sid=abc123; Path=/"],
    "/second": ["__Host-ok=1; Path=/; Secure",
                "__Host-sid=abc123; Path=/; Domain=example.org"],
    "/none": [],
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        for cookie in _COOKIES.get(self.path, []):
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class CookiePrefixTests(unittest.TestCase):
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
        return Context(self.base, profile={"routes": {"cookie_prefix": path}},
                       opener=urllib.request.urlopen)

    def test_a_conforming_host_cookie_is_negative(self):
        results = module.run(self.context("/good"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("__Host-sid[", results[0].evidence)

    def test_a_host_cookie_with_a_domain_is_a_candidate(self):
        results = module.run(self.context("/baddomain"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("host-prefix-with-domain", results[0].evidence)

    def test_a_host_cookie_without_root_path_is_a_candidate(self):
        results = module.run(self.context("/nopath"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("host-prefix-without-root-path", results[0].evidence)

    def test_a_secure_cookie_without_secure_is_a_candidate(self):
        results = module.run(self.context("/nosecure"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("secure-prefix-without-secure", results[0].evidence)

    def test_an_unprefixed_cookie_is_negative(self):
        results = module.run(self.context("/plain"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_second_cookie_is_still_seen(self):
        """The response dict keeps one value per header name; this proves the
        probe reads the full Set-Cookie list instead."""
        results = module.run(self.context("/second"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("__Host-sid", results[0].evidence)
        self.assertEqual(results[0].raw["prefixed"], 2)

    def test_no_cookie_at_all_is_negative(self):
        results = module.run(self.context("/none"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("sets no cookie", results[0].title)
        self.assertIn("set_cookie=0", results[0].evidence)

    def test_the_value_is_never_printed(self):
        results = module.run(self.context("/baddomain"))
        self.assertNotIn("abc123", results[0].evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"cookie_prefix": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
