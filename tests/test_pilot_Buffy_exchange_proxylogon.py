"""Mocked-response tests for the CVE-2021-26855 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

PROBE = "/owa/auth/x.js"


class ExchangeProxyLogonTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_exchange_proxylogon")

    def test_confirmed_on_500_with_localhost_backend(self):
        result, fake = self.run_check(self.mod, "check_exchange_proxylogon", {
            PROBE: [
                (302, {"location": "/owa/auth/logon.aspx"}, ""),
                (500, {"x-calculatedbetarget": "localhost"},
                 "<html>NegotiateSecurityContext failed</html>"),
            ],
        })
        self.assertEqual(result.verdict, "confirmed")
        cookie = fake.calls[1]["headers"].get("Cookie", "")
        self.assertIn("X-AnonResource=true", cookie)
        # boundary: loopback only, never an arbitrary proxy target
        self.assertIn("localhost", cookie)
        self.assertNotIn("http://", cookie)
        self.assertNotIn("https://", cookie)

    def test_not_found_on_patched_503(self):
        result, _ = self.run_check(self.mod, "check_exchange_proxylogon", {
            PROBE: [(302, {}, ""), (503, {}, "Service Unavailable")],
        })
        self.assertEqual(result.verdict, "not_found")

    def test_not_found_when_no_backend_header_appears(self):
        result, _ = self.run_check(self.mod, "check_exchange_proxylogon", {
            PROBE: [(302, {}, ""), (302, {}, "")],
        })
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_when_baseline_already_shows_backend(self):
        result, _ = self.run_check(self.mod, "check_exchange_proxylogon", {
            PROBE: [(500, {"x-calculatedbetarget": "localhost"}, "err"),
                    (500, {"x-calculatedbetarget": "localhost"}, "err")],
        })
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
