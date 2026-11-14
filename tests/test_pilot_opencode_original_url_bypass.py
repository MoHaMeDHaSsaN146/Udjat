"""Mocked tests for the opencode original-url ACL bypass pilot (H1 #737323).

403 baseline plus two header variants (X-Original-Url then X-Rewrite-Url).
No network anywhere - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_original_url_bypass = load_pilot("opencode_original_url_bypass")

ADMIN = "https://example.test/admin"


class OriginalUrlBypassTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": ADMIN}
        with patch("app.checks._http", side_effect=http):
            return opencode_original_url_bypass.check_original_url_acl_bypass(
                self._finding(), inputs, self.project)

    def test_first_variant_confirms_and_stops(self):
        seen = []

        def http(method, url, headers=None, **kwargs):
            seen.append(dict(headers or {}))
            code = 200 if "X-Original-Url" in (headers or {}) else 403
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET " + url, f"HTTP {code}"))
            return code, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("with X-Original-Url", result.summary)
        self.assertEqual(len(seen), 2)  # stopped at first hit, third not sent

    def test_second_variant_confirms(self):
        seen = []

        def http(method, url, headers=None, **kwargs):
            seen.append(dict(headers or {}))
            code = 200 if "X-Rewrite-Url" in (headers or {}) else 403
            return code, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("X-Rewrite-Url", result.summary)
        self.assertEqual(len(seen), opencode_original_url_bypass.REQUEST_CAP)

    def test_no_variant_lifts_the_refusal(self):
        calls = []

        def http(method, url, headers=None, **kwargs):
            calls.append(url)
            return 403, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), opencode_original_url_bypass.REQUEST_CAP)

    def test_open_baseline_has_nothing_to_bypass(self):
        calls = []

        def http(method, url, headers=None, **kwargs):
            calls.append(url)
            return 302, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 1)  # no variant is sent after baseline

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, headers=None, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_out_of_scope_refuses(self):
        def http(method, url, headers=None, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"url": "https://foreign.test/admin"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
