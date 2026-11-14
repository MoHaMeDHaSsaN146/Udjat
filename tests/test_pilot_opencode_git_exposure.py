"""Mocked tests for the opencode git-config pilot (H1 #248693).

One metadata read; markers only. No network anywhere - app.checks._http
is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_git_exposure = load_pilot("opencode_git_exposure")

BASE = "https://example.test"
CONFIG = "[core]\n\trepositoryformatversion = 0\n"


class GitExposureTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_git_exposure.check_git_config_exposure(
                self._finding(), inputs, self.project)

    def test_config_served_confirms_on_marker(self):
        def http(method, url, **kwargs):
            self.assertEqual(("GET", url), ("GET", BASE + "/.git/config"))
            self.assertFalse(kwargs.get("follow_redirects", True))
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET " + url, "HTTP 200"))
            return 200, {}, CONFIG
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("objects_enumerated=never", result.evidence)

    def test_404_page_without_marker_is_not_found(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 404, {}, "custom not-found page"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 1)  # single bounded read

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_url_errors_before_requests(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 200, {}, ""
        result = self._run(http, {"url": ""})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(calls, [])

    def test_out_of_scope_refuses(self):
        def http(method, url, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"url": "https://foreign.test"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
