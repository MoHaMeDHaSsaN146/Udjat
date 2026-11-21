"""Referer-only access control, its hardened twin and the any-Referer control."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import referer_bypass as module
from app.capabilities.base import Context
try:  # discover may put tests/ itself on sys.path
    from tests._bypass_fixture import start
except ImportError:  # pragma: no cover - discovery layout
    from _bypass_fixture import start


class RefererBypassTests(unittest.TestCase):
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

    def test_matching_referer_opens_the_route(self):
        result = self.verdict("/admin/referer")
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(result.raw["variant"], "same-page referer")
        self.assertEqual(result.raw["controls"]["foreign referer"], 403)

    def test_hardened_twin_stays_negative(self):
        self.assertEqual(self.verdict("/admin/referer-hardened").verdict,
                         "negative")

    def test_route_opening_for_any_referer_is_only_a_candidate(self):
        self.assertEqual(self.verdict("/admin/referer-any").verdict, "candidate")

    def test_public_route_is_blocked(self):
        self.assertEqual(self.verdict("/public").verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
