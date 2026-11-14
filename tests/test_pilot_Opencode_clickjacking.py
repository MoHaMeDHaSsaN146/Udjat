"""Pilot unit tests: clickjacking frame protection (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_clickjacking import (
    check_clickjacking_frame_protection,
)


class ClickjackingPilotTests(unittest.TestCase):
    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return check_clickjacking_frame_protection(
                {"hostname": "example.test"},
                {"url": "https://example.test/account"}, None)

    def test_missing_both_protections_confirms(self):
        result = self._run(
            lambda method, url, **kw: (200, {"content-type": "text/html"}, "<html>"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("no X-Frame-Options", result.summary)
        self.assertTrue(result.request_line)

    def test_x_frame_options_denies_is_not_found(self):
        result = self._run(
            lambda method, url, **kw: (
                200, {"content-type": "text/html", "x-frame-options": "DENY"},
                "<html>"))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("frame protection", result.summary)

    def test_csp_frame_ancestors_denies_is_not_found(self):
        result = self._run(
            lambda method, url, **kw: (
                200, {"content-type": "text/html",
                      "content-security-policy": "default-src 'self'; frame-ancestors 'none'"},
                "<html>"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
