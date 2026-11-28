"""CORS: reflected with credentials, reflected alone, wildcard, and fixed."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import cors_misconfig_probe as module
from app.capabilities.base import Context


def _handler(mode: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802 - http.server contract
            origin = self.headers.get("Origin") or ""
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if mode == "echo" and origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            elif mode == "echo-no-cred" and origin:
                self.send_header("Access-Control-Allow-Origin", origin)
            elif mode == "star":
                self.send_header("Access-Control-Allow-Origin", "*")
            elif mode == "fixed":
                self.send_header("Access-Control-Allow-Origin", "https://fixed.example")
            elif mode == "null" and origin == "null":
                self.send_header("Access-Control-Allow-Origin", "null")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    return Handler


def _serve(handler) -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


class CorsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        cls.modes = {}
        for mode in ("echo", "echo-no-cred", "star", "fixed", "null"):
            server, base = _serve(_handler(mode))
            cls.servers.append(server)
            cls.modes[mode] = base

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def verdict(self, mode):
        ctx = Context(self.modes[mode], opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_reflected_with_credentials_is_confirmed(self):
        result = self.verdict("echo")
        self.assertEqual(result.verdict, "confirmed", result.evidence)

    def test_reflected_without_credentials_is_a_candidate(self):
        result = self.verdict("echo-no-cred")
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_wildcard_is_a_candidate(self):
        result = self.verdict("star")
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_fixed_origin_is_negative(self):
        result = self.verdict("fixed")
        self.assertEqual(result.verdict, "negative", result.evidence)


if __name__ == "__main__":
    unittest.main()
