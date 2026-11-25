"""Open redirect: a Location the caller chose, a meta refresh, and a refusal."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import open_redirect_probe as module
from app.capabilities.base import Context


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Production reads a redirect without following it; so does this test."""

    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect).open


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query,
                                      keep_blank_values=True).get("next", [""])[0]
        if parts.path == "/login" and value:
            self.send_response(302)
            self.send_header("Location", value)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if parts.path == "/meta" and value:
            body = (f'<html><head><meta http-equiv="refresh" '
                    f'content="0;url={value}"></head></html>').encode()
        elif parts.path in ("/login", "/meta"):
            body = b"<html><body>sign in</body></html>"
        else:
            body = b"not found"
        self.send_response(200 if parts.path in ("/login", "/meta") else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class OpenRedirectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base, profile={"routes": {"open_redirect": path}},
                      opener=OPENER)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_controlled_location_is_confirmed(self):
        result = self.verdict("/login")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("location", result.evidence)

    def test_a_meta_refresh_is_only_a_candidate(self):
        result = self.verdict("/meta")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("meta", result.evidence)

    def test_a_missing_route_is_blocked_not_negative(self):
        ctx = Context(self.base + "/nowhere",
                      profile={"routes": {"open_redirect": "/nowhere"}},
                      opener=OPENER)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked", result.evidence)

    def test_no_route_is_blocked(self):
        ctx = Context(self.base, opener=OPENER)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked", result.evidence)


if __name__ == "__main__":
    unittest.main()
