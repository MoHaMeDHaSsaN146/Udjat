"""Cache deception: a gated dossier, a cached private page, a hardened twin."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import cache_deception_probe as module
from app.capabilities.base import Context

MARKER = "account-owner-udjat-canary"
PAGE = (f"<html><body><h1>Your account</h1><p>{MARKER}</p>"
        "<p>orders invoices settings</p></body></html>")


class _Handler(BaseHTTPRequestHandler):
    cache = {}

    def do_GET(self):  # noqa: N802 - http.server contract
        raw, _, query = self.path.partition("?")
        weak = raw.startswith("/account-weak")
        hardened = raw.startswith("/account-hard")
        if not (weak or hardened):
            self._send(404, "not found")
            return
        authed = "sid=1" in (self.headers.get("Cookie") or "")
        if raw == "/account-hard":
            if authed:
                self._send(200, PAGE)
            else:
                self._send(302, "", {"Location": "/login"})
            return
        if hardened:
            if authed:
                self._send(200, PAGE, {"Cache-Control": "public, max-age=60"})
            else:
                self._send(302, "", {"Location": "/login"})
            return
        if raw == "/account-weak":
            if authed:
                self._send(200, PAGE)
            else:
                self._send(302, "", {"Location": "/login"})
            return
        if authed:
            _Handler.cache[raw] = PAGE
            self._send(200, PAGE, {"Cache-Control": "public, max-age=60"})
            return
        if raw in _Handler.cache:
            self._send(200, _Handler.cache[raw], {"X-Cache": "HIT"})
            return
        self._send(302, "", {"Location": "/login"})

    def _send(self, status, body, extra=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def log_message(self, *args):
        pass


class CacheDeceptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, path, allow=False):
        return Context(
            self.base,
            profile={"routes": {"cache_deception": path}},
            routes=[{"method": "GET", "path": path}],
            headers={"Cookie": "sid=1"},
            allow_state_change=allow,
            opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier_that_sends_nothing(self):
        ctx = self._ctx("/account-weak")
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier", result.as_dict())
        self.assertEqual(ctx.requests, 0)
        self.assertIn("DO NOT AUTO-RUN", result.raw["dossier"])
        self.assertTrue(any("udjatwcd.css" in item
                            for item in result.raw["requests"]))

    def test_a_cached_private_page_read_anonymously_is_a_candidate(self):
        _Handler.cache.clear()
        result = module.run(self._ctx("/account-weak", allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.as_dict())
        self.assertIn("anonymous", result.title.lower())
        self.assertGreaterEqual(result.raw["overlap"], 0.8)

    def test_the_hardened_twin_stays_negative(self):
        result = module.run(self._ctx("/account-hard", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())

    def test_no_session_is_blocked(self):
        ctx = self._ctx("/account-weak")
        ctx.headers = {}
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
