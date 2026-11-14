"""Mocked tests for the opencode XFF-bypass pilot (H1 #1011767).

Status-only differential (403 baseline -> 200 with the claim); bodies unused.
No network anywhere - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_xff_bypass = load_pilot("opencode_xff_bypass")

ADMIN = "https://example.test/biz/admin"


class XFFBypassTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": ADMIN}
        with patch("app.checks._http", side_effect=http):
            return opencode_xff_bypass.check_xff_internal_bypass(
                self._finding(), inputs, self.project)

    def test_403_baseline_flips_to_200_under_claim(self):
        calls = []

        def http(method, url, headers=None, **kwargs):
            calls.append(dict(headers or {}))
            code = 403 if "X-Forwarded-For" not in (headers or {}) else 200
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET " + url, f"HTTP {code}"))
            return code, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(result.evidence, "statuses=[403, 200]; note_headers=[]")
        self.assertEqual(len(calls), opencode_xff_bypass.REQUEST_CAP)

    def test_claim_refused_everywhere_is_not_found(self):
        def http(method, url, headers=None, **kwargs):
            code = 403 if "X-Forwarded-For" not in (headers or {}) else 401
            return code, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_open_baseline_has_nothing_to_bypass(self):
        def http(method, url, headers=None, **kwargs):
            return 200, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("baseline was not a 403", result.summary)

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, headers=None, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_out_of_scope_refuses(self):
        def http(method, url, headers=None, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"url": "https://foreign.test/x"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
