"""CSP nonce: a static value is reused, a per-response value is not, cache HIT."""
from __future__ import annotations

import threading
import unittest
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import csp_nonce_reuse_probe as module
from app.capabilities.base import Context

_STATIC = "staticnonce1234567890"


class _Handler(BaseHTTPRequestHandler):
    calls = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).calls += 1
        body = b"<html><script nonce='" + b"x" * 8 + b"'>x</script></html>"
        if self.path == "/none":
            body = b"<html><p>no policy here</p></html>"
        if self.path == "/static":
            policy = f"script-src 'nonce-{_STATIC}'"
            age = None
        elif self.path == "/cached":
            policy = f"script-src 'nonce-{_STATIC}'"
            age = "120"
        elif self.path == "/random":
            policy = f"script-src 'nonce-{uuid.uuid4().hex}'"
            age = None
        else:
            policy = "script-src 'self'"
            age = None
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if policy:
            self.send_header("Content-Security-Policy", policy)
        if age:
            self.send_header("Age", age)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class CspNonceReuseTests(unittest.TestCase):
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
        return Context(self.base, profile={"routes": {"csp_nonce": path}},
                       opener=urllib.request.urlopen)

    def test_a_static_nonce_is_reused(self):
        results = module.run(self.context("/static"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("nonce_1=stat", results[0].evidence)
        self.assertNotIn(_STATIC, results[0].evidence)

    def test_a_random_nonce_is_negative(self):
        results = module.run(self.context("/random"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_cache_hit_is_inconclusive(self):
        results = module.run(self.context("/cached"))
        self.assertEqual(results[0].verdict, "inconclusive", results[0].evidence)

    def test_a_policy_without_a_nonce_is_negative(self):
        results = module.run(self.context("/none"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_nonce_attribute_without_a_policy_is_negative_and_one_request(self):
        _Handler.calls = 0
        results = module.run(self.context("/"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("policy=present", results[0].evidence)
        self.assertEqual(_Handler.calls, 1, "the second GET was unnecessary")

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"csp_nonce": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
