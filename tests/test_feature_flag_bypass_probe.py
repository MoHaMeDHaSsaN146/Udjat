"""An invented flag name that changes the page means the client picks flags."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import feature_flag_bypass_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        flag = self.headers.get(module.FLAG_HEADER) or ""
        if "feature_flag=" in self.path:
            flag = flag or "query"
        if self.path.startswith("/vuln") and flag:
            body = "<html>beta features enabled</html>"
        elif self.path.startswith("/vuln"):
            body = "<html>normal page</html>"
        else:
            body = "<html>static page</html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class FeatureFlagTests(unittest.TestCase):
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
        return Context(self.base, profile={"routes": {"feature_flag": path}},
                       opener=urllib.request.urlopen)

    def test_a_header_flag_that_changes_the_page_is_a_candidate(self):
        result = module.run(self.context("/vuln"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("header X-Feature-Flag", result.raw["changed"])

    def test_a_static_page_is_negative(self):
        result = module.run(self.context("/static"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertEqual(result.raw["changed"], [])

    def test_three_requests_only(self):
        ctx = self.context("/vuln")
        module.run(ctx)
        self.assertEqual(ctx.requests, 3)

    def test_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"feature_flag": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
