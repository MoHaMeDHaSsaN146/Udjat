"""Traversal read: a real climb, an ignored parameter, and a missing oracle."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import traversal_read_probe as module
from app.capabilities.base import Context

ROBOTS = b"User-agent: *\nDisallow: /admin\nDisallow: /shop\n"


def _handler(mode: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802 - http.server contract
            parts = urllib.parse.urlsplit(self.path)
            value = urllib.parse.parse_qs(parts.query,
                                          keep_blank_values=True).get("file", [""])[0]
            if parts.path == "/robots.txt" or mode == "ignored":
                body, status = ROBOTS, 200
            elif mode == "traversal" and value.endswith("robots.txt") and ".." in value:
                body, status = ROBOTS, 200
            else:
                body, status = b"not found", 404
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _serve(handler) -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


class TraversalReadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        cls.hit, cls.hit_base = _serve(_handler("traversal"))
        cls.servers.append(cls.hit)
        cls.ignored, cls.ignored_base = _serve(_handler("ignored"))
        cls.servers.append(cls.ignored)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def verdict(self, base):
        ctx = Context(base, profile={"settings": {"file_params": ["file"]}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_real_climb_is_confirmed(self):
        result = self.verdict(self.hit_base)
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("sha=", result.evidence)

    def test_an_ignored_parameter_is_inconclusive(self):
        result = self.verdict(self.ignored_base)
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_public_file_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"settings": {"file_params": ["file"]}},
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked", result.evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context(self.hit_base, opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked", result.evidence)


if __name__ == "__main__":
    unittest.main()
