"""Mocked tests for the opencode pprof pilot (H1 #1385906).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_pprof = load_pilot("opencode_pprof")

BASE = "https://example.test"
INDEX = ("Types of profiles available:<br><a href=goroutine>goroutine</a> "
         "<a href=heap>heap</a> <a href=block>block</a>")


class PprofTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_pprof.check_golang_pprof_debug_exposed(
                {"hostname": "example.test"}, inputs, self.project)

    def test_index_confirms_and_profiles_never_fetched(self):
        fetched = []

        def http(method, url, **kwargs):
            fetched.append((method, url))
            self.assertEqual((method, url), ("GET", BASE + "/debug/pprof/"))
            return 200, {}, INDEX
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(fetched, [("GET", BASE + "/debug/pprof/")])

    def test_auth_enforced_is_not_found(self):
        result = self._run(lambda m, u, **k: (403, {}, "forbidden"))
        self.assertEqual(result.verdict, "not_found")

    def test_wrong_body_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "<html>app</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
