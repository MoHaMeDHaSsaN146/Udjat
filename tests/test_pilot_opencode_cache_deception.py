"""Mocked tests for the opencode web-cache-deception pilot (H1 #1271944).

Uses the operator's own test-account marker; marker presence stays boolean.
No network anywhere - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_cache_deception = load_pilot("opencode_cache_deception")

BASE = "https://example.test/account/settings"
MARKER = "operator-marker-string"


class CacheDeceptionTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE, "marker": MARKER,
                            "cookie": "sid=own-test-session"}
        with patch("app.checks._http", side_effect=http):
            return opencode_cache_deception.check_web_cache_deception_marker(
                self._finding(), inputs, self.project)

    def test_private_marker_with_cacheable_headers_confirms(self):
        seen = []

        def http(method, url, **kwargs):
            seen.append(url)
            headers = {"cache-control": "max-age=60"} if url.endswith(".css") else {}
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET " + url, "HTTP 200"))
            body = MARKER
            return 200, headers, MARKER
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("cache-control", result.evidence)
        self.assertNotIn(MARKER, result.evidence)  # marker value never stored
        self.assertEqual(len(seen), 1)  # stopped at first hit

    def test_marker_without_cache_headers_is_not_found(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 200, {}, MARKER
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 2)  # both variants tried

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_marker_errors_before_requests(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 200, {}, ""
        result = self._run(http, {"url": BASE, "marker": ""})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(calls, [])

    def test_out_of_scope_refuses(self):
        def http(method, url, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"url": "https://foreign.test/x", "marker": MARKER})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
