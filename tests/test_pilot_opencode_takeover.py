"""Mocked tests for the opencode subdomain-takeover pilot (H1 #665398).

Read-only: one GET of the dangling canonical name; no DNS modification.
No network anywhere - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_takeover = load_pilot("opencode_takeover")

CNAME = "dangling.example.test"
OUTSIDE = "https://foreign.test/"


class TakeoverTests(PilotCase):
    def setUp(self):
        super().setUp()
        from app import scope
        scope.write_scope(self.root, ["https://" + CNAME])

    def _finding(self):
        return {"hostname": CNAME}

    def _run(self, http, inputs=None):
        inputs = inputs or {"cname": CNAME}
        with patch("app.checks._http", side_effect=http):
            return opencode_takeover.check_subdomain_takeover_dangling(
                self._finding(), inputs, self.project)

    def test_provider_marker_with_404_confirms(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", "https://" + CNAME + "/"))
            self.assertFalse(kwargs.get("follow_redirects", True))
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET " + url,
                                                    "HTTP 404 marker-page"))
            return 404, {}, opencode_takeover.DEFAULT_MARKER
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("marker=matched", result.evidence)

    def test_live_site_is_not_found(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 200, {}, "well-known app text"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 1)  # single bounded read

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("dns failure")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_cname_errors_without_requests(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 404, {}, ""
        result = self._run(http, {"cname": ""})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(calls, [])

    def test_out_of_scope_canonical_refuses(self):
        def http(method, url, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"cname": "not-scope.test"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
