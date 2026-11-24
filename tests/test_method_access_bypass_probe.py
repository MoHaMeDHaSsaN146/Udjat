"""A guard written against GET only, and WebDAV answering PROPFIND."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import method_access_bypass_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _respond(self, body: bytes, status: int, location: str = ""):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/guarded"):
            self._respond(b"", 302, "/login")
        elif self.path.startswith("/dav"):
            self._respond(b"<html>secret</html>", 200)
        else:
            self._respond(b"<html>open</html>", 200)

    def do_HEAD(self):
        if self.path.startswith("/guarded"):
            self._respond(b"<html>secret</html>", 200)
        elif self.path.startswith("/dav"):
            self._respond(b"<html>secret</html>", 302, "/login")
        else:
            self._respond(b"<html>open</html>", 200)

    def do_PROPFIND(self):
        if self.path.startswith("/dav"):
            self._respond(b"<?xml version='1.0'?><D:multistatus/>", 207)
        else:
            self._respond(b"", 405)

    def _any(self):
        self._respond(b"<html>secret</html>", 200)

    do_UDJATPROBE = _any


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The transport under test never follows a redirect: the 302 is the evidence."""

    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect).open


class MethodAccessBypassTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path):
        return Context(self.base,
                       profile={"routes": {"method_bypass": path}},
                       opener=_OPENER)

    def test_head_returning_the_page_is_a_candidate(self):
        result = module.run(self.context("/guarded"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("HEAD", result.raw.get("method", "HEAD"))

    def test_webdav_propfind_is_reported(self):
        result = module.run(self.context("/dav"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_an_open_page_is_negative(self):
        result = module.run(self.context("/open"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("not guarded", result.title)

    def test_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"method_bypass": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
