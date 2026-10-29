"""Pilot unit tests: Host-header auth bypass (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_host_header_auth_bypass import (
    check_host_header_auth_bypass,
)


class HostHeaderAuthBypassPilotTests(unittest.TestCase):
    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return check_host_header_auth_bypass(
                {"hostname": "example.test"},
                {"url": "https://example.test/", "param": "/admin",
                 "spoof_host": "localhost"}, None)

    def test_denied_to_allowed_confirms(self):
        def fake(method, url, **kw):
            if (kw.get("headers") or {}).get("Host") == "localhost":
                return 200, {}, "admin body must not be stored"
            return 403, {}, "denied body must not be stored"

        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("Host-header authentication bypass", result.summary)
        self.assertNotIn("admin body", result.evidence)
        self.assertTrue(result.request_line.endswith("/admin"))

    def test_both_denied_is_not_found(self):
        result = self._run(lambda method, url, **kw: (403, {}, "denied"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
