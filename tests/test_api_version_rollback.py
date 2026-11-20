"""Older version, unknown-version control and hardened twin for the version probe."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import api_version_rollback as module
from app.capabilities.base import Context
try:  # discover may put tests/ itself on sys.path
    from tests._bypass_fixture import start
except ImportError:  # pragma: no cover - discovery layout
    from _bypass_fixture import start


class ApiVersionRollbackTests(unittest.TestCase):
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

    def test_previous_version_is_confirmed(self):
        result = self.verdict("/api/v2/admin")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("previous", result.evidence)

    def test_hardened_twin_stays_negative(self):
        self.assertEqual(self.verdict("/api/v2/admin-hardened").verdict,
                         "negative")

    def test_unknown_version_answering_is_only_a_candidate(self):
        # Any version answers, so the unknown-version control does not hold.
        self.assertEqual(self.verdict("/api/v2/admin-any").verdict,
                         "candidate")

    def test_unversioned_route_is_blocked(self):
        self.assertEqual(self.verdict("/public").verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
