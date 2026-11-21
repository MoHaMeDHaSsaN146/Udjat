"""Three download surfaces: reflected filename, fixed filename, and inline."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import reflected_file_download_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("q", [""])[0]
        body = b"file"
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        if parts.path == "/download":
            self.send_header("Content-Disposition",
                             f'attachment; filename="{value}"')
        elif parts.path == "/fixed":
            self.send_header("Content-Disposition",
                             'attachment; filename="report.pdf"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ReflectedDownloadTests(unittest.TestCase):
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
                      profile={"routes": {"reflected_download":
                                          {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_reflected_filename_is_a_candidate(self):
        result = self.verdict("/download")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn(".html", result.evidence)

    def test_a_fixed_filename_is_negative(self):
        result = self.verdict("/fixed")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("fixed", result.title)

    def test_an_inline_response_is_negative(self):
        result = self.verdict("/inline")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("not a download", result.title)

    def test_no_endpoint_is_blocked(self):
        ctx = Context(self.base, routes=[{"method": "GET", "path": "/plain"}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
