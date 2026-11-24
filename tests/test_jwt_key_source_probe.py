"""JWT key source: jku/jwk/path-shaped kid/alg=none are candidates, a plain
HS256 token is not.

The fixture issues real, well-formed tokens so the decode path is exercised end
to end. Nothing here is forged or replayed — the probe only reads what the page
already sent.
"""
from __future__ import annotations

import base64
import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import jwt_key_source_probe as module
from app.capabilities.base import Context


def _seg(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _token(header: dict) -> str:
    return f"{_seg(header)}.{_seg({'sub': '1'})}.sig"


_TOKENS = {
    "/plain": _token({"alg": "HS256", "typ": "JWT"}),
    "/jku": _token({"alg": "RS256", "jku": "https://keys.example/jwks.json"}),
    "/jwk": _token({"alg": "RS256", "jwk": {"kty": "RSA", "n": "..."}}),
    "/kid": _token({"alg": "HS256", "kid": "../../etc/passwd"}),
    "/none": _token({"alg": "none"}),
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html>no token here</html>"
        token = _TOKENS.get(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if token:
            self.send_header("Set-Cookie", f"session={token}; Path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class JwtKeySourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path):
        return Context(self.base, profile={"routes": {"jwt": path}},
                       opener=urllib.request.urlopen)

    def test_a_plain_hs256_token_is_negative(self):
        results = module.run(self.context("/plain"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("alg=hs256", results[0].evidence)

    def test_a_jku_claim_is_a_candidate(self):
        results = module.run(self.context("/jku"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("jku claim", results[0].evidence)

    def test_an_embedded_jwk_is_a_candidate(self):
        results = module.run(self.context("/jwk"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("embedded jwk claim", results[0].evidence)

    def test_a_path_shaped_kid_is_a_candidate(self):
        results = module.run(self.context("/kid"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("kid contains a path character", results[0].evidence)

    def test_alg_none_is_a_candidate(self):
        results = module.run(self.context("/none"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("alg=none", results[0].evidence)

    def test_a_page_without_a_token_is_negative(self):
        results = module.run(self.context("/nothing"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("tokens=0", results[0].evidence)

    def test_the_token_is_never_printed(self):
        results = module.run(self.context("/jku"))
        token_prefix = _TOKENS["/jku"].split(".")[0]
        self.assertNotIn(token_prefix, results[0].evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"jwt": "/"}}, timeout=1,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
