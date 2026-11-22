"""Username enumeration: a leaky login, a hardened twin and the opt-in gate."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import username_enum_probe as module
from app.capabilities.base import Context

KNOWN = "known@example.test"
UNKNOWN = "nobody@example.test"


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 - http.server contract
        size = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            body = {}
        user = str(body.get("username") or "")
        if self.path == "/leaky":
            if user == KNOWN:
                code, message = 200, "Incorrect password for this account"
            else:
                code, message = 401, "No account with that email"
        else:
            code, message = 401, "Invalid email or password"
        payload = json.dumps({"message": message}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class UsernameEnumTests(unittest.TestCase):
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

    def _ctx(self, path, **settings):
        config = {"path": path, "known": KNOWN, "unknown": UNKNOWN, **settings}
        return Context(self.base, profile={"settings": {"username_enum": config}},
                       opener=urllib.request.urlopen)

    def test_opt_in_is_required(self):
        self.assertEqual(module.run(Context(self.base)), [])

    def test_incomplete_config_is_blocked(self):
        ctx = Context(self.base, profile={"settings": {
            "username_enum": {"path": "/leaky", "known": KNOWN}}})
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")

    def test_status_and_message_difference_is_confirmed(self):
        result = module.run(self._ctx("/leaky"))[0]
        self.assertEqual(result.verdict, "confirmed", result.as_dict())
        self.assertIn("status=200", result.evidence)
        self.assertIn("status=401", result.evidence)

    def test_identical_message_is_negative(self):
        result = module.run(self._ctx("/hardened"))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())
        self.assertGreaterEqual(result.raw["similarity"], 0.95)


if __name__ == "__main__":
    unittest.main()
