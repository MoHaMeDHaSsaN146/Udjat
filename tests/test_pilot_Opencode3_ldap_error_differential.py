"""Pilot batch 3 unit tests: LDAP error differential (mocked HTTP only)."""
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_ldap_error_differential import (
    check_ldap_error_differential,
)


class LdapPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_ldap_error_differential(
                {"hostname": "example.test"},
                {"url": "https://example.test/search", "param": "q"}, None)
        return result, calls

    def test_ldap_error_confirms(self):
        def fake(method, url, **kw):
            if "uid" in urllib.parse.unquote_plus(url):
                return 500, {}, "javax.naming.NamingException: bad search filter"
            return 200, {}, "two results"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertIn("javax.naming", result.evidence)

    def test_same_response_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (200, {}, "two results"))
        self.assertEqual(result.verdict, "not_found")

    def test_baseline_ldap_error_is_not_found(self):
        def fake(method, url, **kw):
            return 500, {}, "LDAPException"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
