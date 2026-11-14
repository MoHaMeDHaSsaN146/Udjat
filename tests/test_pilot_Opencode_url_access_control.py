"""Pilot unit tests: URL-based access control bypass (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_url_access_control import (
    check_url_based_access_control,
)


class UrlAccessControlPilotTests(unittest.TestCase):
    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return check_url_based_access_control(
                {"hostname": "example.test"},
                {"url": "https://example.test/", "param": "/admin"}, None)

    def test_override_header_bypass_confirms(self):
        def fake(method, url, **kw):
            if (kw.get("headers") or {}).get("X-Original-URL") == "/admin":
                return 200, {}, "admin body must not be stored"
            return 403, {}, "denied body must not be stored"

        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("URL-based access control bypass", result.summary)
        self.assertNotIn("admin body", result.evidence)

    def test_override_still_denied_is_not_found(self):
        result = self._run(lambda method, url, **kw: (403, {}, "denied"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
