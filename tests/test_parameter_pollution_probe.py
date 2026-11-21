"""Three duplicate-parameter semantics, plus the two non-answers.

The fixture implements what a real stack does with ``?q=a&q=b``: concatenate,
keep the last, or keep the first.  Only the concatenating stack is a
``candidate``; the other two are single-value semantics and must stay
``negative``.  A page that never echoes the value must not be judged at all.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import parameter_pollution_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        values = urllib.parse.parse_qs(parts.query,
                                       keep_blank_values=True).get("q", [])
        if parts.path == "/concat":
            body = "|".join(values)
        elif parts.path == "/last":
            body = values[-1] if values else ""
        elif parts.path == "/first":
            body = values[0] if values else ""
        else:
            body = "nothing to echo"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ParameterPollutionTests(unittest.TestCase):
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
                      profile={"routes": {"parameter_pollution":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_concatenating_stack_is_a_candidate(self):
        result = self.verdict("/concat")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("first=True second=True", result.evidence)

    def test_last_occurrence_is_negative(self):
        result = self.verdict("/last")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("last-occurrence", result.evidence)

    def test_first_occurrence_is_negative(self):
        result = self.verdict("/first")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("first-occurrence", result.evidence)

    def test_a_page_that_does_not_echo_is_inconclusive(self):
        result = self.verdict("/silent")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_parameter_is_blocked_not_negative(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("No query parameter", results[0].title)


if __name__ == "__main__":
    unittest.main()
