"""HEAD-only method tampering, a missing-route control and a hardened twin."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import method_tampering_bypass as module
from app.capabilities.base import Context
try:  # discover may put tests/ itself on sys.path
    from tests._bypass_fixture import start
except ImportError:  # pragma: no cover - discovery layout
    from _bypass_fixture import start


class MethodTamperingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base, routes=[{"method": "GET", "path": path}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_head_opens_where_get_denies(self):
        self.assertEqual(self.verdict("/admin/head-only").verdict, "confirmed")

    def test_hardened_twin_stays_negative(self):
        self.assertEqual(self.verdict("/admin/head-hardened").verdict, "negative")

    def test_head_answering_for_missing_routes_is_only_a_candidate(self):
        self.assertEqual(self.verdict("/admin/head-any").verdict, "candidate")

    def test_public_route_is_blocked(self):
        # No protected route means there is nothing the method test can target.
        self.assertEqual(self.verdict("/public").verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
