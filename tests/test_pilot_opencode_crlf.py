"""Mocked tests for the opencode CRLF pilot check (H1 #2147132).

Confirmation-only: a canary cookie name reaching a response header confirms;
bodies are never read. No network anywhere - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_crlf = load_pilot("opencode_crlf")

INJECTED_URL = "https://example.test/authorize"
OUTSIDE_URL = "https://foreign.test/authorize"


class CRLFTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": INJECTED_URL, "param": "next"}
        with patch("app.checks._http", side_effect=http):
            return opencode_crlf.check_crlf_response_splitting(
                self._finding(), inputs, self.project)

    def test_encoded_variant_canary_in_set_cookie_confirms(self):
        def http(method, url, **kwargs):
            self.assertEqual(method, "GET")
            headers = {}
            # second variant carries the raw percent-encoded tail
            if "%0d%0aSet-Cookie" in url:
                headers = {"set-cookie": "udjat-crlf-confirm=confirm-only"}
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange(
                    "GET " + url, f"HTTP 302 {headers}"))
            return 302, headers, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("set-cookie", result.summary)
        self.assertIn("variant=2", result.evidence)
        self.assertIsNotNone(result.checked_at)

    def test_first_variant_real_crlf_confirms(self):
        # First variant carries the real \r\n (urlencoded to %0D%0A); the fake
        # acknowledges an echoed Set-Cookie for it.
        def http(method, url, **kwargs):
            headers = {}
            if "%0D%0ASet-Cookie" in url:
                headers = {"set-cookie": "udjat-crlf-confirm=confirm-only"}
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET crlf-variant", "HTTP 302"))
            return 302, headers, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")

    def test_no_canary_reaches_header_is_not_found_and_bounded(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 302, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertLessEqual(len(calls), opencode_crlf.REQUEST_CAP)

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("connection refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_out_of_scope_refuses_before_any_request(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 302, {}, ""
        result = self._run(http, {"url": OUTSIDE_URL, "param": "next"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)
        self.assertEqual(calls, [])

    def test_missing_fields_error_without_requests(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 302, {}, ""
        result = self._run(http, {"url": "", "param": ""})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
