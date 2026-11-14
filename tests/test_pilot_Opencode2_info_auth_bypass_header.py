"""Pilot batch 2 unit tests: auth bypass via disclosed header (mocked HTTP)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_info_auth_bypass_header import (
    check_info_auth_bypass_header,
)


class AuthBypassHeaderPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url, kw.get("headers") or {}))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_info_auth_bypass_header(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_spoofed_disclosed_header_confirms(self):
        def fake(method, url, **kw):
            if method == "TRACE":
                return 200, {"x-custom-ip-authorization": "203.0.113.9"}, ""
            if kw.get("headers"):
                return 200, {}, "admin panel"
            return 403, {}, "denied"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[-1][0], "GET")
        self.assertEqual(
            calls[-1][2].get("x-custom-ip-authorization"), "127.0.0.1")
        self.assertNotIn("admin panel", result.evidence)

    def test_spoofed_request_still_denied_is_not_found(self):
        def fake(method, url, **kw):
            if method == "TRACE":
                return 405, {}, ""
            return 403, {}, "denied"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_already_public_admin_is_not_a_bypass(self):
        def fake(method, url, **kw):
            if method == "TRACE":
                return 405, {}, ""
            return 200, {}, "public admin"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
