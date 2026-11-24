"""OIDC discovery: a deprecated grant is the finding, not the document."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import oidc_discovery_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "weak"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "missing":
            status, body = 404, "not found"
        elif Handler.mode == "weak":
            status, body = 200, ('{"issuer":"https://id.test","authorization_endpoint":'
                                 '"https://id.test/auth","token_endpoint":"https://id.test/token",'
                                 '"grant_types_supported":["authorization_code","implicit"]}')
        else:
            status, body = 200, ('{"issuer":"https://id.test","authorization_endpoint":'
                                 '"https://id.test/auth","grant_types_supported":'
                                 '["authorization_code"]}')
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class OidcTests(unittest.TestCase):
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

    def test_an_implicit_grant_is_a_candidate(self):
        result = self._run("weak")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("implicit", result.raw["weak"])

    def test_a_clean_document_is_negative(self):
        self.assertEqual(self._run("clean").verdict, "negative")

    def test_a_missing_document_is_negative(self):
        self.assertEqual(self._run("missing").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
