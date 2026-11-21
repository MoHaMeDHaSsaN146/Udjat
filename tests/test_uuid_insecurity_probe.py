"""Three identifier surfaces: v1, v4, and none."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import uuid_insecurity_probe as module
from app.capabilities.base import Context

V1 = "6f1e2a3c-1b2c-11ee-9d3a-0242ac120002"
V4 = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        if path == "/api/ordered":
            body = f'{{"items":[{{"id":"{V1}"}},{{"id":"{V1}"}}]}}'
        elif path == "/api/random":
            body = f'{{"items":[{{"id":"{V4}"}}]}}'
        else:
            body = '{"items":[]}'
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class UuidTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base,
                      profile={"routes": {"uuid": path}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_v1_identifier_is_a_candidate(self):
        result = self.verdict("/api/ordered")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("uuids=2", result.evidence)

    def test_a_v4_identifier_is_negative(self):
        result = self.verdict("/api/random")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_identifier_is_inconclusive(self):
        result = self.verdict("/api/empty")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
