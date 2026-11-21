"""Three ESI surfaces: evaluating, echoing, and dropping the payload."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import esi_marker_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("q", [""])[0]
        if parts.path == "/esi":
            body = value.replace("<!--esi-->", "")
        elif parts.path == "/plain":
            body = value
        else:
            body = "no echo"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class EsiMarkerTests(unittest.TestCase):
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
                      profile={"routes": {"esi_marker":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_consumed_marker_is_a_candidate(self):
        result = self.verdict("/esi")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("joined=True", result.evidence)

    def test_a_literal_marker_is_negative(self):
        result = self.verdict("/plain")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_page_without_echo_is_inconclusive(self):
        result = self.verdict("/silent")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
