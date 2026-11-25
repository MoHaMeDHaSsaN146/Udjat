"""A tenant base path must reach its own discovery document, not the root one."""
from __future__ import annotations

import http.server
import json
import threading
import unittest
import urllib.request

from app.capabilities import oidc_discovery_probe as module
from app.capabilities.base import Context

WEAK = {"issuer": "http://lab/root", "authorization_endpoint": "http://lab/a",
        "grant_types_supported": ["implicit"]}
CLEAN = {"issuer": "http://lab/t", "authorization_endpoint": "http://lab/t/a",
         "grant_types_supported": ["authorization_code"]}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        body = WEAK if self.path == "/.well-known/openid-configuration" else CLEAN
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TenantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_the_root_document_is_weak(self):
        result = module.run(Context(self.base + "/", opener=urllib.request.urlopen))[0]
        self.assertEqual(result.verdict, "candidate")

    def test_the_tenant_document_is_clean(self):
        result = module.run(Context(self.base + "/t/", opener=urllib.request.urlopen))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("/t/.well-known", result.url)


if __name__ == "__main__":
    unittest.main()
