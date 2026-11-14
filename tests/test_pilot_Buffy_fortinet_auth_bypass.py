"""Mocked-response tests for the CVE-2022-40684 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

PATH = "/api/v2/cmdb/system/admin"


class FortinetAuthBypassTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_fortinet_auth_bypass")

    def test_confirmed_when_spoofed_request_is_200_and_plain_is_401(self):
        result, fake = self.run_check(self.mod, "check_fortinet_auth_bypass", {
            PATH: [
                (401, {}, '{"error": "authentication required"}'),
                (200, {"content-type": "application/json"},
                 '{"results": [{"admintype": "super_admin", "passwd": "SECRET-HASH"}]}'),
            ],
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn("SECRET-HASH", result.evidence + result.summary)
        self.assertIn("Forwarded", fake.calls[1]["headers"])
        self.assertNotIn("Forwarded", fake.calls[0]["headers"])
        # read-only: no write verb was ever used
        self.assertEqual({c["method"] for c in fake.calls}, {"GET"})

    def test_not_found_when_headers_are_not_trusted(self):
        result, _ = self.run_check(self.mod, "check_fortinet_auth_bypass", {
            PATH: [(401, {}, "denied"), (403, {}, "denied")],
        })
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_when_endpoint_is_public(self):
        result, _ = self.run_check(self.mod, "check_fortinet_auth_bypass", {
            PATH: [(200, {}, "[]"), (200, {}, "[]")],
        })
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
