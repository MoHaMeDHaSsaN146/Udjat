"""Privilege flag, specificity control and hardened twin for the flag probe."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import privilege_parameter_probe as module
from app.capabilities.base import Context
try:  # discover may put tests/ itself on sys.path
    from tests._bypass_fixture import start
except ImportError:  # pragma: no cover - discovery layout
    from _bypass_fixture import start


class PrivilegeParameterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path, headers=None):
        ctx = Context(self.base, routes=[{"method": "GET", "path": path}],
                      headers=headers or {}, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_admin_flag_is_confirmed(self):
        result = self.verdict("/admin/param")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("query-admin", result.evidence)

    def test_authenticated_flag_is_tried(self):
        result = self.verdict("/admin/param")
        self.assertEqual(result.verdict, "confirmed")
        # The fixture opens for any declared flag; the probe must include the
        # boolean session flag the article uses, not only admin/is_admin.
        self.assertIn(("authenticated", "true"), module.FLAGS)

    def test_hardened_twin_stays_negative(self):
        self.assertEqual(self.verdict("/admin/param-hardened").verdict, "negative")

    def test_any_parameter_is_only_a_candidate(self):
        # The unrelated-parameter control also opens it, so it cannot confirm.
        self.assertEqual(self.verdict("/admin/param-any").verdict, "candidate")

    def test_public_route_is_blocked(self):
        self.assertEqual(self.verdict("/public").verdict, "blocked")

    def test_cookie_flag_is_tried_when_a_session_exists(self):
        result = self.verdict("/admin/param-cookie",
                              headers={"Cookie": "sid=abc"})
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("cookie-admin", result.evidence)


if __name__ == "__main__":
    unittest.main()
