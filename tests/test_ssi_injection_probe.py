"""Three SSI surfaces: evaluating, echoing, and dropping the directive.

The evaluating fixture replaces the directive with a date, which is the only
thing the probe accepts as proof.  A page that echoes it, or that removes it
without a recognisable replacement, must not be reported as a finding.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import ssi_injection_probe as module
from app.capabilities.base import Context

_DIRECTIVE = '<!--#echo var="DATE_LOCAL" -->'


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("q", [""])[0]
        if parts.path == "/ssi":
            body = value.replace(_DIRECTIVE,
                                 "Saturday, 21-Nov-2026 11:00:00 UTC")
        elif parts.path == "/plain":
            body = value
        elif parts.path == "/strip":
            body = value.replace(_DIRECTIVE, "")
        else:
            body = "nothing"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class SsiInjectionTests(unittest.TestCase):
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
                      profile={"routes": {"ssi_injection":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_an_evaluating_page_is_a_candidate(self):
        result = self.verdict("/ssi")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("evaluated", result.title)

    def test_an_echoing_page_is_negative(self):
        result = self.verdict("/plain")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_page_that_drops_the_directive_is_inconclusive(self):
        result = self.verdict("/strip")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
