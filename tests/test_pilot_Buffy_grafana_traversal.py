"""Mocked-response tests for the CVE-2021-43798 pilot check. No network."""
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

BASELINE = "/public/plugins/alertlist/plugin.json"
PROBE = "/public/plugins/alertlist/../../../../../VERSION"


class GrafanaTraversalTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_grafana_traversal")

    def test_confirmed_when_version_file_is_served(self):
        result, fake = self.run_check(self.mod, "check_grafana_traversal", {
            BASELINE: (200, {"content-type": "application/json"}, '{"id": "alertlist"}'),
            PROBE: (200, {"content-type": "text/plain"}, "8.2.6\n"),
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("8.2.6", result.evidence)
        # boundary: no sensitive host file is ever requested
        for call in fake.calls:
            for needle in ("passwd", "grafana.ini", "sqlite", "shadow"):
                self.assertNotIn(needle, call["url"])

    def test_not_found_when_traversal_is_404(self):
        result, _ = self.run_check(self.mod, "check_grafana_traversal", {
            BASELINE: (200, {}, "{}"),
            PROBE: (404, {}, "not found"),
        })
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_when_baseline_plugin_is_absent(self):
        result, _ = self.run_check(self.mod, "check_grafana_traversal", {
            BASELINE: (404, {}, ""),
            PROBE: (404, {}, ""),
        })
        self.assertEqual(result.verdict, "inconclusive")

    def test_inconclusive_when_200_is_not_a_version_file(self):
        result, _ = self.run_check(self.mod, "check_grafana_traversal", {
            BASELINE: (200, {}, "{}"),
            PROBE: (200, {"content-type": "text/html"}, "<html>login</html>"),
        })
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
