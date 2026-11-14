"""Mocked-response tests for the CVE-2022-22965 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

URL = "/submit"
TARGET = {"url": "https://example.test/submit"}
CONTROL = "udjat_unknown_parameter"
PROBE = "class.module.classLoader.DefaultAssertionStatus"


class Spring4ShellTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_spring4shell")

    def test_confirmed_when_only_the_binder_probe_is_rejected(self):
        result, fake = self.run_check(self.mod, "check_spring4shell", {
            URL: [
                (200, {}, "form"),
                (400, {}, "Bad Request"),
            ],
        }, inputs=TARGET)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn(CONTROL, fake.calls[0]["url"])
        self.assertIn(PROBE, fake.calls[1]["url"])
        self.assertEqual(len(fake.calls), 2)

    def test_not_found_when_probe_is_ignored(self):
        result, _ = self.run_check(self.mod, "check_spring4shell", {
            URL: [(200, {}, "form"), (200, {}, "form")],
        }, inputs=TARGET)
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_when_both_are_400(self):
        result, _ = self.run_check(self.mod, "check_spring4shell", {
            URL: [(400, {}, "bad"), (400, {}, "bad")],
        }, inputs=TARGET)
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
