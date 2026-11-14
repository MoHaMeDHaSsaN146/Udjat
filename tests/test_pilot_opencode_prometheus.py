"""Mocked tests for the opencode Prometheus pilot (H1 #1200583).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_prometheus = load_pilot("opencode_prometheus")

BASE = "https://example.test"
METRICS = ("# HELP go_gc_duration_seconds A summary\n"
           "# TYPE promhttp_metric_handler_requests_total counter\n"
           "go_gc_duration_seconds{quantile=\"0\"} 0.001\n"
           "promhttp_metric_handler_requests_in_flight 1\n"
           "http_requests_total 4242\n")


class PrometheusTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_prometheus.check_prometheus_metrics_exposed(
                {"hostname": "example.test"}, inputs, self.project)

    def test_family_names_confirms_values_not_quoted(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BASE + "/metrics"))
            return 200, {}, METRICS
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("families_count=2", result.evidence)
        self.assertNotIn("4242", result.evidence)

    def test_absent_endpoint_is_not_found(self):
        result = self._run(lambda m, u, **k: (404, {}, "app page"))
        self.assertEqual(result.verdict, "not_found")

    def test_scope_refusal_before_request(self):
        result = self._run(lambda m, u, **k: self.fail("no request"),
                           {"url": "https://foreign.test"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
