"""Mocked tests for the opencode3 phpunit_config pilot (H1 #543775).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode3_phpunit_config = load_pilot("opencode3_phpunit_config")

BASE = "https://example.test"
HIT = "<phpunit><testsuite name='t'></testsuite></phpunit>"
MISS = '<html>ok</html>'

class TPhpunitconfigexposed(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode3_phpunit_config.check_phpunit_config_exposed(
                {"hostname": "example.test"}, inputs, self.project)

    def test_confirms_on_marker_match(self):
        fetched = []

        def http(method, url, **kwargs):
            fetched.append((method, url))
            return 200, {}, HIT
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(fetched, [("GET", BASE + "/phpunit.xml")])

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
