"""Mocked-response tests for the CVE-2024-0012 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

ZTP = "/php/ztp_gate.php/.js.map"
ZTP_PAGE = "<html><title>Zero Touch Provisioning</title></html>"


class PanosAuthBypassTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_panos_auth_bypass")

    def test_confirmed_when_header_returns_ztp_page(self):
        result, fake = self.run_check(self.mod, "check_panos_auth_bypass", {
            ZTP: [
                (302, {"location": "/php/login.php?"}, ""),
                (200, {"content-type": "text/html"}, ZTP_PAGE),
            ],
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(fake.calls[1]["headers"].get("X-PAN-AUTHCHECK"), "off")
        self.assertNotIn("X-PAN-AUTHCHECK", fake.calls[0]["headers"])
        # boundary: no administrative API is ever requested
        for call in fake.calls:
            self.assertNotIn("/api/", call["url"])

    def test_not_found_when_header_is_ignored(self):
        result, _ = self.run_check(self.mod, "check_panos_auth_bypass", {
            ZTP: [(302, {"location": "/php/login.php?"}, ""),
                  (302, {"location": "/php/login.php?"}, "")],
        })
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_when_200_is_not_the_appliance_page(self):
        result, _ = self.run_check(self.mod, "check_panos_auth_bypass", {
            ZTP: [(302, {}, ""), (200, {"content-type": "text/html"}, "<html>proxy</html>")],
        })
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
