"""Mocked tests for the opencode Jenkins-script pilot (H1 #1492447).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_jenkins_script = load_pilot("opencode_jenkins_script")

BASE = "https://example.test"
CONSOLE = "<html><title>Script Console</title><body>Groovy script editor"
RUN_MARKER = "println 'doomed'"


class JenkinsScriptTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_jenkins_script.check_jenkins_script_console_reachable(
                {"hostname": "example.test"}, inputs, self.project)

    def test_console_page_confirms_without_evaluation(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BASE + "/script"))
            return 200, {}, CONSOLE + RUN_MARKER
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("markers=['Groovy', 'Script Console']", result.evidence)
        self.assertNotIn("doomed", result.evidence)

    def test_auth_enforced_is_not_found(self):
        result = self._run(lambda m, u, **k: (403, {}, "forbidden"))
        self.assertEqual(result.verdict, "not_found")

    def test_fallback_path_used_when_first_absent(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            if url == BASE + "/jenkins/script":
                return 200, {}, CONSOLE
            return 404, {}, "jenkins home"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
