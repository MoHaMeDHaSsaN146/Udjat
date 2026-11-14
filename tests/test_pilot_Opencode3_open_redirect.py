"""Pilot batch 3 unit tests: open redirect (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_open_redirect import check_open_redirect


class OpenRedirectPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_open_redirect(
                {"hostname": "example.test"},
                {"url": "https://example.test/login", "param": "next"}, None)
        return result, calls

    def test_external_location_confirms(self):
        result, calls = self._run(
            lambda method, url, **kw: (
                302, {"location": "https://evil.example/udjat"}, ""))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)
        self.assertIn("evil.example", result.evidence)

    def test_internal_location_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (302, {"location": "/home"}, ""))
        self.assertEqual(result.verdict, "not_found")

    def test_non_redirect_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (
                200, {"location": "https://evil.example/udjat"}, ""))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
