"""An RP ID is compared with the host that serves the page."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import webauthn_rp_probe as module
from app.capabilities.base import Context

_PAGE = ("<html><script>navigator.credentials.get({publicKey: {}});</script>"
         "</html>")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/login"):
            raw, status = _PAGE.encode(), 200
            ctype = "text/html"
        elif self.path.startswith("/options"):
            raw = json.dumps({"rp": {"id": self.server.rp_id}}).encode()
            status, ctype = 200, "application/json"
        elif self.path.startswith("/plain"):
            raw, status, ctype = b"<html>no passkeys here</html>", 200, "text/html"
        else:
            raw, status, ctype = b"nope", 404, "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class WebauthnRpTests(unittest.TestCase):
    def server(self, rp_id):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        srv.rp_id = rp_id
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        host, port = srv.server_address
        return f"http://{host}:{port}"

    def context(self, base):
        return Context(base, profile={"routes": {"webauthn": "/login",
                                                 "webauthn_options": "/options"}},
                       opener=urllib.request.urlopen)

    def test_a_page_without_webauthn_is_negative(self):
        base = self.server("127.0.0.1")
        ctx = Context(base, profile={"routes": {"webauthn": "/plain"}},
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("does not use WebAuthn", result.title)

    def test_no_advertised_rp_id_is_negative(self):
        base = self.server("127.0.0.1")
        ctx = Context(base, profile={"routes": {"webauthn": "/login"}},
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("no RP ID", result.title)

    def test_the_category_stays_non_critical(self):
        self.assertEqual(module.CATEGORY, "CONFIG")

    def test_an_unreachable_page_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"webauthn": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
