"""Pilot batch 3 unit tests: OAuth redirect_uri (mocked HTTP only)."""
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_oauth_redirect_uri import (
    check_oauth_redirect_uri,
)


class OAuthRedirectPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_oauth_redirect_uri(
                {"hostname": "example.test"},
                {"url": "https://example.test", "client_id": "pilot-client"},
                None)
        return result, calls

    def test_external_redirect_confirms(self):
        def fake(method, url, **kw):
            target = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query)["redirect_uri"][0]
            return 302, {"location": target}, ""

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)
        self.assertIn("client_id=pilot-client", calls[0])
        self.assertIn("state=udjat-state", calls[0])

    def test_fixed_location_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (
                302, {"location": "https://example.test/login"}, ""))
        self.assertEqual(result.verdict, "not_found")

    def test_missing_client_id_is_error(self):
        result = check_oauth_redirect_uri(
            {"hostname": "example.test"},
            {"url": "https://example.test"}, None)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
