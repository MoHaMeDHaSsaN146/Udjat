"""Mocked-response tests for the CVE-2023-23752 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

PRIMARY = "/api/index.php/v1/config/application?public=true"
FALLBACK = "/api/v1/config/application?public=true"


class JoomlaApiAccessTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_joomla_api_access")

    def test_confirmed_on_unauthenticated_json(self):
        result, fake = self.run_check(self.mod, "check_joomla_api_access", {
            PRIMARY: (200, {"content-type": "application/vnd.api+json"},
                      '{"data": {"attributes": {"password": "SECRET-DB-PASS"}}}'),
        })
        self.assertEqual(result.verdict, "confirmed")
        # boundary: reachability only — the credentials in the body stay out
        self.assertNotIn("SECRET-DB-PASS", result.evidence + result.summary)
        self.assertEqual(len(fake.calls), 1)

    def test_not_found_when_both_paths_are_denied(self):
        result, fake = self.run_check(self.mod, "check_joomla_api_access", {
            PRIMARY: (401, {}, '{"errors": [{"code": 401}]}'),
            FALLBACK: (403, {}, ""),
        })
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual([c["url"] for c in fake.calls],
                         ["https://example.test" + PRIMARY,
                          "https://example.test" + FALLBACK])

    def test_inconclusive_on_html_200(self):
        result, _ = self.run_check(self.mod, "check_joomla_api_access", {
            PRIMARY: (200, {"content-type": "text/html"}, "<html>home</html>"),
        })
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
