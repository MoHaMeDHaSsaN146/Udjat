"""Three exports: armed, guarded, and one that drops the field.

The armed export puts the value at a cell boundary untouched; the guarded one
prefixes it with an apostrophe.  A detector that only searched for the marker
would call both of them findings, which is the false positive this fixture
exists to catch.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import csv_injection_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("q", [""])[0]
        if parts.path == "/export":
            body = f"id,name\n1,{value}\n"
        elif parts.path == "/safe":
            body = f"id,name\n1,'{value}\n"
        elif parts.path == "/spaceguard":
            body = f"id,name\n1, {value}\n"
        elif parts.path == "/quoted":
            body = f'id,name\n1,"{value}"\n'
        else:
            body = "id,name\n1,static\n"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class CsvInjectionTests(unittest.TestCase):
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
                      profile={"routes": {"csv_export":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_an_armed_cell_is_a_candidate(self):
        result = self.verdict("/export")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("armed=1", result.evidence)

    def test_a_guarded_cell_is_negative(self):
        result = self.verdict("/safe")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("guarded=1", result.evidence)

    def test_a_space_guard_is_negative(self):
        # The guard is a leading space; stripping it before the test would
        # turn this into a false positive.
        result = self.verdict("/spaceguard")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("guarded=1", result.evidence)

    def test_a_quoted_formula_is_still_a_candidate(self):
        # Quotes around a cell do not stop a spreadsheet from evaluating it.
        result = self.verdict("/quoted")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("armed=1", result.evidence)

    def test_a_missing_field_is_inconclusive(self):
        result = self.verdict("/silent")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
