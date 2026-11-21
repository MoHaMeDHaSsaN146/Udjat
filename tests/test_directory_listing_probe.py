"""Directory listing: Apache-style, nginx-style, a denial, and derivation."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import directory_listing_probe as module
from app.capabilities.base import Context

APACHE = ("<html><head><title>Index of /files</title></head><body>"
          "<a href='../'>Parent Directory</a><a href='a.txt'>a.txt</a>"
          "<a href='b.txt'>b.txt</a></body></html>")
NGINX = ("<html><head><title>Directory listing for /files/</title></head>"
         "<body><a href='a.txt'>a.txt</a><a href='b.txt'>b.txt</a>"
         "<a href='c.txt'>c.txt</a></body></html>")
WELCOME = "<html><body>welcome</body></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        status, body = 404, "not found"
        if path == "/files/":
            status, body = 200, APACHE
        elif path == "/nginx/":
            status, body = 200, NGINX
        elif path == "/denied/":
            status, body = 403, "forbidden"
        elif path == "/plain/":
            status, body = 200, WELCOME
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class DirectoryListingTests(unittest.TestCase):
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

    def verdict(self, directory=None, routes=None):
        profile = {"routes": {"directory_listing": directory}} if directory else {}
        ctx = Context(self.base, profile=profile, routes=routes or [],
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_apache_index_is_confirmed(self):
        result = self.verdict("/files/")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("entries", result.evidence)

    def test_nginx_index_is_confirmed(self):
        result = self.verdict("/nginx/")
        self.assertEqual(result.verdict, "confirmed", result.evidence)

    def test_a_denial_is_negative(self):
        result = self.verdict("/denied/")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_plain_page_is_not_a_listing(self):
        result = self.verdict("/plain/")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_the_directory_is_derived_from_a_route(self):
        result = self.verdict(None, [{"method": "GET", "path": "/files/a.txt"}])
        self.assertEqual(result.verdict, "confirmed", result.evidence)

    def test_without_a_path_it_refuses(self):
        result = self.verdict(None, [])
        self.assertEqual(result.verdict, "blocked", result.evidence)


if __name__ == "__main__":
    unittest.main()
