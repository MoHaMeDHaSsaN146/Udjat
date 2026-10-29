"""Pilot unit tests: Host-header routing SSRF (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_host_routing_ssrf import (
    check_host_header_routing_ssrf,
)


class HostRoutingSsrfPilotTests(unittest.TestCase):
    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return check_host_header_routing_ssrf(
                {"hostname": "example.test"},
                {"url": "https://example.test/", "internal_host": "192.168.0.1",
                 "param": "/admin"}, None)

    def test_internal_host_redirect_confirms(self):
        def fake(method, url, **kw):
            if (kw.get("headers") or {}).get("Host") == "192.168.0.1":
                return 302, {"location": "/admin"}, "internal body must not be stored"
            return 200, {}, "public body"

        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("routing-based SSRF", result.summary)
        self.assertNotIn("internal body", result.evidence)

    def test_no_routing_difference_is_not_found(self):
        result = self._run(lambda method, url, **kw: (200, {}, "public"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
