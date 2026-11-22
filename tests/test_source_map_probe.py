"""Source maps: a readable map with sourcesContent, a 404, and no reference."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import source_map_probe as module
from app.capabilities.base import Context

MAP = {
    "version": 3,
    "file": "app.js",
    "sources": ["src/cart.ts", "src/auth.ts"],
    "sourcesContent": ["export const cart = 1;", "export const auth = 2;"],
    "mappings": "AAAA",
}


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server contract
        if self.path == "/":
            body = ('<html><script src="/static/app.js"></script>'
                    '<script src="https://elsewhere.invalid/x.js"></script>'
                    "</html>")
            self._send(200, body, "text/html")
        elif self.path == "/hard":
            self._send(200, '<script src="/static/hard.js"></script>', "text/html")
        elif self.path == "/static/app.js":
            self._send(200, "var a=1;//# sourceMappingURL=app.js.map", "text/javascript")
        elif self.path == "/static/app.js.map":
            self._send(200, json.dumps(MAP), "application/json")
        elif self.path == "/static/hard.js":
            self._send(200, "var b=2;//# sourceMappingURL=missing.map", "text/javascript")
        else:
            self._send(404, "not found", "text/plain")

    def _send(self, status, body, ctype):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class SourceMapTests(unittest.TestCase):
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

    def _ctx(self, path):
        return Context(self.base,
                       profile={"routes": {"source_map": path}},
                       opener=urllib.request.urlopen)

    def test_map_with_embedded_sources_is_a_candidate(self):
        result = module.run(self._ctx("/"))[0]
        self.assertEqual(result.verdict, "candidate", result.as_dict())
        self.assertIn("original source", result.title)
        self.assertEqual(result.raw["embedded"], 2)
        self.assertEqual(result.raw["sources"], 2)

    def test_missing_map_is_negative(self):
        result = module.run(self._ctx("/hard"))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())

    def test_cross_origin_script_is_not_followed(self):
        result = module.run(self._ctx("/"))[0]
        self.assertNotIn("elsewhere.invalid", json.dumps(result.raw))
        self.assertEqual(result.raw["script"], "app.js")


if __name__ == "__main__":
    unittest.main()
