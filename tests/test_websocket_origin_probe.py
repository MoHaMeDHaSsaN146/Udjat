"""CSWSH Origin probe: open, strict and gated handshake servers."""
from __future__ import annotations

import base64
import hashlib
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import websocket_origin_probe as module
from app.capabilities.base import Context

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _Handler(BaseHTTPRequestHandler):
    mode = "open"
    allowed = ""

    def do_GET(self):  # noqa: N802 - http.server contract
        origin = self.headers.get("Origin", "")
        key = self.headers.get("Sec-WebSocket-Key", "")
        if self.mode == "deny" or (self.mode == "strict" and origin != self.allowed):
            body = b"forbidden"
            self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        digest = hashlib.sha1((key + GUID).encode("ascii")).digest()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept",
                         base64.b64encode(digest).decode("ascii"))
        self.end_headers()

    def log_message(self, *args):
        pass


class WebSocketOriginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        _Handler.allowed = cls.base
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, budget=10):
        return Context(self.base, routes=[{"method": "GET", "path": "/ws"}],
                       max_requests=budget)

    def test_open_origin_is_confirmed(self):
        _Handler.mode = "open"
        result = module.run(self._ctx())[0]
        self.assertEqual(result.verdict, "confirmed", result.as_dict())
        self.assertIn(module.FOREIGN_ORIGIN, result.evidence)
        self.assertIn("no frame was sent", result.evidence)

    def test_origin_allowlist_is_negative(self):
        _Handler.mode = "strict"
        result = module.run(self._ctx())[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())
        self.assertIn("Origin is enforced", result.evidence)

    def test_gate_on_both_origins_is_blocked(self):
        _Handler.mode = "deny"
        result = module.run(self._ctx())[0]
        self.assertEqual(result.verdict, "blocked", result.as_dict())
        self.assertIn("hides the Origin decision", result.evidence)

    def test_no_route_is_blocked(self):
        result = module.run(Context(self.base, routes=[]))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("No WebSocket route", result.title)

    def test_budget_for_two_handshakes_is_checked(self):
        result = module.run(self._ctx(budget=1))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("two handshakes", result.title)


if __name__ == "__main__":
    unittest.main()
