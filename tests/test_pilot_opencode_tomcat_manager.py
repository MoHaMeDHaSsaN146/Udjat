"""Mocked tests for the opencode Tomcat-manager pilot (H1 #1364022).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_tomcat_manager = load_pilot("opencode_tomcat_manager")

BASE = "https://example.test"


class TomcatManagerTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_tomcat_manager.check_tomcat_manager_reachable(
                {"hostname": "example.test"}, inputs, self.project)

    def test_manager_page_confirms_without_actions(self):
        def http(method, url, **kwargs):
            self.assertEqual(method, "GET")
            if url == BASE + "/manager/html":
                return 200, {}, "<html><title>Tomcat Web Application Manager</title>"
            return 404, {}, "missing"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")

    def test_auth_challenge_is_not_found_after_first_path(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 401, {"WWW-Authenticate": "Basic"}, "locked"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("auth-enforced", result.evidence)
        self.assertEqual(len(calls), 1)

    def test_absent_paths_bounded_to_two_requests(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 404, {}, "app page"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 2)

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
