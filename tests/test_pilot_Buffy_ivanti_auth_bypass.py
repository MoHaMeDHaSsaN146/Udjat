"""Mocked-response tests for the CVE-2023-46805 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

PATH = "/api/v1/configuration/users/user-roles/user-role/rest-userrole1/web/web-bookmarks/bookmark"


class IvantiAuthBypassTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_ivanti_auth_bypass")

    def test_confirmed_on_empty_403(self):
        result, fake = self.run_check(self.mod, "check_ivanti_auth_bypass", {
            PATH: (403, {"content-type": "text/html"}, ""),
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        # boundary: the system-information bypass route is never touched
        self.assertNotIn("system-information", fake.calls[0]["url"])

    def test_not_found_when_block_page_is_served(self):
        result, _ = self.run_check(self.mod, "check_ivanti_auth_bypass", {
            PATH: (403, {"content-type": "text/html"},
                   "<html>Access to the Web site is blocked by your administrator.</html>"),
        })
        self.assertEqual(result.verdict, "not_found")

    def test_confirmed_on_unauthenticated_200_without_keeping_body(self):
        result, _ = self.run_check(self.mod, "check_ivanti_auth_bypass", {
            PATH: (200, {"content-type": "application/json"},
                   '{"bookmarks": [{"name": "SECRET-BOOKMARK"}]}'),
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn("SECRET-BOOKMARK", result.evidence + result.summary)

    def test_inconclusive_on_login_redirect(self):
        result, _ = self.run_check(self.mod, "check_ivanti_auth_bypass", {
            PATH: (302, {"location": "/dana-na/auth/url_default/welcome.cgi"}, ""),
        })
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
