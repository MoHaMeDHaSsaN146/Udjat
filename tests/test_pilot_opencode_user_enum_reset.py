"""Mocked tests for the opencode password-reset-enumeration pilot (H1 #806151).

Two POSTs: synthetic non-existent address versus the operator's OWN test
account. Message texts stay masked. No network - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_user_enum_reset = load_pilot("opencode_user_enum_reset")

RESET = "https://example.test/password/reset"
OWN = "operator@example.test"


class UserEnumResetTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": RESET, "test_email": OWN}
        with patch("app.checks._http", side_effect=http):
            return opencode_user_enum_reset.check_password_reset_user_enum(
                self._finding(), inputs, self.project)

    def test_distinct_wording_confirms(self):
        calls = []

        def http(method, url, body=None, **kwargs):
            calls.append((method, url, body))
            captured = kwargs.get("capture")
            if len(calls) == 1:
                head = "no user was found"
            else:
                head = "if the account exists, mail is sent"
            if captured is not None:
                captured.append(checks.HTTPExchange("POST " + url, "HTTP 200"))
            return 200, {}, f"<html>{head}</html>\n"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("messages_differ=true", result.evidence)
        self.assertEqual(len(calls), opencode_user_enum_reset.REQUEST_CAP)

    def test_identical_wording_is_not_found(self):
        def http(method, url, body=None, **kwargs):
            return 200, {}, "<html>identity wording</html>"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("messages_differ=false", result.evidence)

    def test_rate_limit_wording_is_not_found_not_error(self):
        def http(method, url, body=None, **kwargs):
            return 429, {}, "too many attempts, try again later"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_empty_body_still_compares(self):
        def http(method, url, body=None, **kwargs):
            return 200, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")  # both heads empty

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, body=None, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_credentials_error(self):
        calls = []

        def http(method, url, body=None, **kwargs):
            calls.append(url)
            return 200, {}, ""
        result = self._run(http, {"url": RESET, "test_email": ""})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(calls, [])

    def test_out_of_scope_refuses(self):
        def http(method, url, body=None, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"url": "https://foreign.test/reset",
                                  "test_email": OWN})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
