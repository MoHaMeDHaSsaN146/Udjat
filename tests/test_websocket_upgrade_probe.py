"""WebSocket surface: a real handshake, a wrong digest, a gate, no upgrade."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import websocket_upgrade_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class WebSocketUpgradeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path):
        return Context(self.base, profile={"routes": {"websocket": path}},
                       opener=urllib.request.urlopen)

    def run_for(self, path):
        results = module.run(self.context(path))
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_valid_handshake_confirms_the_surface(self):
        result = self.run_for("/ws/echo")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("accept=ok", result.evidence)
        self.assertEqual(result.status, 101)

    def test_a_wrong_accept_digest_is_inconclusive(self):
        result = self.run_for("/ws/wrong-accept")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)
        self.assertIn("accept=mismatch", result.evidence)

    def test_a_gate_is_inconclusive(self):
        result = self.run_for("/ws/gate")
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("gate", result.title)

    def test_a_plain_response_is_negative(self):
        result = self.run_for("/ws/hardened")
        self.assertEqual(result.verdict, "negative")
        self.assertIn("status=404", result.evidence)

    def test_an_unreachable_endpoint_is_blocked(self):
        ctx = Context("http://127.0.0.1:1", opener=urllib.request.urlopen,
                      timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
