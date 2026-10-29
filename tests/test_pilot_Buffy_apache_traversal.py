"""Mocked-response tests for the CVE-2021-41773 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

PROBE = "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"
CONTROL = "/cgi-bin/udjat-no-such-alias-file"


class ApacheTraversalTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_apache_traversal")

    def test_confirmed_when_traversal_200_and_control_denied(self):
        result, fake = self.run_check(self.mod, "check_apache_traversal", {
            PROBE: (200, {"content-type": "text/plain"}, "root:x:0:0:SECRET-BODY"),
            CONTROL: (404, {}, "not found"),
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("200", result.evidence)
        # boundary: the fetched file body is never echoed into evidence
        self.assertNotIn("SECRET-BODY", result.evidence + result.summary)
        self.assertNotIn("root:x", result.evidence + result.summary)
        self.assertEqual([c["url"] for c in fake.calls],
                         ["https://example.test" + PROBE,
                          "https://example.test" + CONTROL])
        self.assertTrue(result.request_line.endswith(CONTROL))

    def test_not_found_when_traversal_refused(self):
        result, _ = self.run_check(self.mod, "check_apache_traversal", {
            PROBE: (403, {}, "Forbidden"),
            CONTROL: (404, {}, "not found"),
        })
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_on_catch_all_200(self):
        result, _ = self.run_check(self.mod, "check_apache_traversal", {
            PROBE: (200, {}, "welcome"),
            CONTROL: (200, {}, "welcome"),
        })
        self.assertEqual(result.verdict, "inconclusive")

    def test_scope_refusal_is_an_error_not_a_verdict(self):
        result, fake = self.run_check(self.mod, "check_apache_traversal",
                                      {}, host="not-in-scope.test")
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
