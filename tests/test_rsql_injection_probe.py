"""Three filter surfaces: a wildcard that widens, one that does not, one rejected."""
from __future__ import annotations

import http.server
import json
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import rsql_injection_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("filter", [""])[0]
        if parts.path == "/api/reject" and "*" in value:
            body = b'{"error":"bad filter"}'
            self.send_response(400)
        else:
            if parts.path == "/api/same" or value == "id==1":
                items = [{"id": 1}]
            elif value == "id==*":
                items = [{"id": 1}, {"id": 2}, {"id": 3}]
            else:
                items = []
            body = json.dumps({"items": items}).encode()
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class RsqlTests(unittest.TestCase):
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
                      profile={"routes": {"rsql":
                                          {"path": path, "param": "filter"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_widening_wildcard_is_a_candidate(self):
        result = self.verdict("/api/items")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("200/3", result.evidence)

    def test_a_flat_wildcard_is_negative(self):
        result = self.verdict("/api/same")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_rejected_wildcard_is_negative(self):
        result = self.verdict("/api/reject")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("rejected", result.title)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
