"""Mocked tests for the opencode Grafana pilot (H1 #764731).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_grafana = load_pilot("opencode_grafana")

BASE = "https://example.test"
HOME = '{"meta":{"canEdit":false},"dashboard":{"id":1,"title":"Home"}}'
QUERY_TEXT = '"datasource":{"queries":[{"refId":"A","expr":"up"}]}'


class GrafanaTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_grafana.check_grafana_anon_dashboards(
                {"hostname": "example.test"}, inputs, self.project)

    def test_anonymous_home_confirms_without_queries(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BASE + "/api/dashboards/home"))
            return 200, {}, HOME + QUERY_TEXT
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("marker=dashboard-key", result.evidence)
        self.assertNotIn("refId", result.evidence)

    def test_auth_enforced_is_not_found(self):
        result = self._run(lambda m, u, **k: (401, {}, {"message": "unauthorized"}))
        self.assertEqual(result.verdict, "not_found")

    def test_wrong_body_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "<html>login page</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(TimeoutError("slow"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
