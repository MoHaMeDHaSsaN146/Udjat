"""Object store: an open listing, a denial, an empty listing, no target."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import bucket_listing_probe as module
from app.capabilities.base import Context

LIST = ("<?xml version='1.0'?><ListBucketResult><Name>b</Name>"
        "<Contents><Key>a.txt</Key></Contents>"
        "<Contents><Key>b.txt</Key></Contents></ListBucketResult>")
EMPTY = "<?xml version='1.0'?><ListBucketResult><Name>b</Name></ListBucketResult>"
DENIED = "<?xml version='1.0'?><Error><Code>AccessDenied</Code></Error>"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        status, body = 404, "not found"
        if path == "/open":
            status, body = 200, LIST
        elif path == "/empty":
            status, body = 200, EMPTY
        elif path == "/denied":
            status, body = 403, DENIED
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class BucketListingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base, profile={"routes": {"bucket": path}},
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_an_open_listing_is_confirmed(self):
        result = self.verdict("/open")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("keys", result.evidence)

    def test_an_empty_listing_is_inconclusive(self):
        result = self.verdict("/empty")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_a_denial_is_negative(self):
        result = self.verdict("/denied")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_without_a_target_it_refuses(self):
        ctx = Context(self.base, routes=[], opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
