"""robots.txt: the finding is the disclosed path, not the file's existence."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import robots_disclosure_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "sensitive"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "subpath":
            if self.path == "/sub/robots.txt":
                status, body = 200, "User-agent: *\nDisallow: /internal\n"
            else:
                status, body = 404, "not found"
        elif Handler.mode == "sitemap" and self.path == "/sitemap.xml":
            status, body = 200, "<urlset><url><loc>https://x/admin/panel</loc></url></urlset>"
        elif Handler.mode == "missing":
            status, body = 404, "not found"
        elif Handler.mode == "sensitive":
            status, body = 200, "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"
        else:
            status, body = 200, "User-agent: *\nDisallow: /shop\n"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class RobotsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_a_sensitive_disallow_is_a_candidate(self):
        result = self._run("sensitive")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("/admin", result.raw["paths"])

    def test_an_ordinary_disallow_is_negative(self):
        self.assertEqual(self._run("plain").verdict, "negative")

    def test_a_missing_file_is_negative(self):
        self.assertEqual(self._run("missing").verdict, "negative")

    def test_a_sitemap_with_a_sensitive_path_is_a_candidate(self):
        result = self._run("sitemap")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("/admin/panel", result.raw["paths"])

    def test_a_robots_file_under_a_sub_path_is_read(self):
        # The lab gap: a site mounted under a prefix serves /sub/robots.txt and
        # returns 404 at the root, so the root-only probe called it negative.
        Handler.mode = "subpath"
        ctx = Context(
            self.base,
            profile={"settings": {"robots_path": "/sub/robots.txt"}},
            opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("/internal", result.raw["paths"])


if __name__ == "__main__":
    unittest.main()
