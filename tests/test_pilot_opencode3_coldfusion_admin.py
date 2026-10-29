"""Mocked tests for the opencode3 coldfusion_admin pilot (H1 #223948).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode3_coldfusion_admin = load_pilot("opencode3_coldfusion_admin")

BASE = "https://example.test"
HIT = 'ColdFusion Administrator'
MISS = '<html>x</html>'

class TColdfusionadminexposed(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode3_coldfusion_admin.check_coldfusion_admin_exposed(
                {"hostname": "example.test"}, inputs, self.project)

    def test_confirms_on_marker_match(self):
        fetched = []

        def http(method, url, **kwargs):
            fetched.append((method, url))
            return 200, {}, HIT
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(fetched, [("GET", BASE + "/CFIDE/administrator/index.cfm")])

    def test_auth_enforced_is_not_found(self):
        result = self._run(lambda m, u, **k: (403, {}, "forbidden"))
        self.assertEqual(result.verdict, "not_found")

    def test_wrong_response_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, MISS))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
