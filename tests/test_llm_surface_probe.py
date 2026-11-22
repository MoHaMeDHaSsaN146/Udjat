"""LLM surface: open catalogue, gated catalogue, empty catalogue and no route."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import llm_surface_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server contract
        if self.path == "/v1/models":
            body, code = {"data": [{"id": "model-a"}, {"id": "model-b"}]}, 200
        elif self.path == "/gated/v1/models":
            body, code = {"error": "unauthorized"}, 401
        elif self.path == "/empty/v1/models":
            body, code = {"object": "list", "data": []}, 200
        else:
            body, code = {"error": "not found"}, 404
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class LlmSurfaceTests(unittest.TestCase):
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

    def _ctx(self, route):
        return Context(self.base, profile={"routes": {"llm": route}},
                       opener=urllib.request.urlopen)

    def test_open_catalogue_is_confirmed(self):
        result = module.run(self._ctx("/v1"))[0]
        self.assertEqual(result.verdict, "confirmed", result.as_dict())
        self.assertIn("model-a", result.evidence)
        self.assertIn("no prompt was sent", result.evidence)

    def test_gated_catalogue_is_blocked(self):
        result = module.run(self._ctx("/gated/v1"))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("gated", result.title)

    def test_empty_catalogue_is_negative(self):
        result = module.run(self._ctx("/empty/v1"))[0]
        self.assertEqual(result.verdict, "negative")

    def test_no_declared_route_is_blocked(self):
        result = module.run(Context(self.base))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("No LLM route", result.title)


if __name__ == "__main__":
    unittest.main()
