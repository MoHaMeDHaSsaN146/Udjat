"""Pilot batch 2 unit tests: 2FA first-factor bypass (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_2fa_simple_bypass import (
    check_2fa_simple_bypass,
)


class TwoFactorBypassPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url, kw.get("headers") or {}))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_2fa_simple_bypass(
                {"hostname": "example.test"},
                {"url": "https://example.test", "username": "pilot",
                 "password": "pilot-pass"}, None)
        return result, calls

    def test_account_reachable_after_first_factor_confirms(self):
        def fake(method, url, **kw):
            if method == "POST":
                return 302, {
                    "location": "/login2",
                    "set-cookie": "session=abc; Path=/; HttpOnly",
                }, ""
            return 200, {}, "<h1>My Account</h1><a>Log out</a>"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual([c[0] for c in calls], ["POST", "GET"])
        self.assertEqual(calls[-1][2].get("Cookie"), "session=abc")
        self.assertNotIn("pilot-pass", result.evidence)
        self.assertNotIn("session=abc", result.evidence)

    def test_second_factor_redirect_is_not_found(self):
        def fake(method, url, **kw):
            if method == "POST":
                return 302, {
                    "location": "/login2",
                    "set-cookie": "session=abc; Path=/",
                }, ""
            return 302, {"location": "/login2"}, ""

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_failed_login_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (200, {}, "Invalid username or password"))
        self.assertEqual(result.verdict, "not_found")

    def test_missing_credentials_is_error(self):
        result = check_2fa_simple_bypass(
            {"hostname": "example.test"}, {"url": "https://example.test"}, None)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
