"""Mocked tests for the opencode debug.log pilot (H1 #775504).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_debug_log = load_pilot("opencode_debug_log")

BASE = "https://example.test"
LOG = ("2026-10-23 ERROR db conn refused host=prod-db\n"
       "2026-10-23 WARNING retry 1 host=prod-db\n"
       "password=topsecret\n")


class DebugLogTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_debug_log.check_exposed_debug_log_file(
                {"hostname": "example.test"}, inputs, self.project)

    def test_prefix_markers_confirmed_and_lines_not_quoted(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BASE + "/debug.log"))
            return 200, {}, LOG
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("ERROR=1", result.evidence)
        self.assertNotIn("topsecret", result.evidence)
        self.assertNotIn("prod-db", result.evidence)

    def test_absent_file_is_not_found(self):
        result = self._run(lambda m, u, **k: (404, {}, "app page"))
        self.assertEqual(result.verdict, "not_found")

    def test_plain_text_without_markers_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "some static asset"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
