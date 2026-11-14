"""Mocked-response tests for the CVE-2017-5638 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

URL = "/upload.action"
TARGET = {"url": "https://example.test/upload.action"}


class StrutsS2045Test(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_struts_s2045")

    def test_confirmed_when_marker_header_carries_the_product(self):
        result, fake = self.run_check(self.mod, "check_struts_s2045", {
            URL: [
                (200, {}, "ok"),
                (200, {"x-udjat-struts": "3007"}, "ok"),
            ],
        }, inputs=TARGET)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("3007", result.evidence)
        self.assertEqual(len(fake.calls), 2)
        baseline, probe = fake.calls
        self.assertIn("multipart/form-data; boundary=", baseline["headers"]["Content-Type"])
        self.assertIn("addHeader", probe["headers"]["Content-Type"])
        # boundary: the probe never asks for command execution
        joined = probe["headers"]["Content-Type"].lower()
        for banned in ("runtime", "exec(", "cmd", "processbuilder"):
            self.assertNotIn(banned, joined)

    def test_not_found_when_header_is_not_evaluated(self):
        result, _ = self.run_check(self.mod, "check_struts_s2045", {
            URL: [(200, {}, "ok"), (200, {}, "ok")],
        }, inputs=TARGET)
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_when_marker_is_wrong(self):
        result, _ = self.run_check(self.mod, "check_struts_s2045", {
            URL: [(200, {}, "ok"), (200, {"x-udjat-struts": "1"}, "ok")],
        }, inputs=TARGET)
        self.assertEqual(result.verdict, "inconclusive")

    def test_waf_injected_marker_on_baseline_is_not_confirmed(self):
        result, _ = self.run_check(self.mod, "check_struts_s2045", {
            URL: [(200, {"x-udjat-struts": "3007"}, "ok"),
                  (200, {"x-udjat-struts": "3007"}, "ok")],
        }, inputs=TARGET)
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
