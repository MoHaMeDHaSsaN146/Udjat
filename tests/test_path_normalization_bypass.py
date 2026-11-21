"""Normalization shapes of the same access-control bypass, plus controls."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import path_normalization_bypass as module
from app.capabilities.base import Context
try:  # discover may put tests/ itself on sys.path
    from tests._bypass_fixture import start
except ImportError:  # pragma: no cover - discovery layout
    from _bypass_fixture import start


class PathNormalizationTests(unittest.TestCase):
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

    def test_exact_route_is_confirmed(self):
        result = self.verdict("/admin")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("403", result.evidence)
        self.assertIn("200", result.evidence)

    def test_renamed_route_is_confirmed(self):
        self.assertEqual(self.verdict("/staff/panel").verdict, "confirmed")

    def test_structural_route_is_confirmed(self):
        self.assertEqual(self.verdict("/internal/reports").verdict, "confirmed")

    def test_trailing_slash_variant_is_confirmed(self):
        result = self.verdict("/admin/slash")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw["variant"], "trailing-slash")

    def test_hardened_twin_stays_negative(self):
        self.assertEqual(self.verdict("/admin/hardened").verdict, "negative")

    def test_public_route_is_blocked(self):
        self.assertEqual(self.verdict("/public").verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
