"""Mocked tests for the opencode RabbitMQ pilot (H1 #753602).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import scope

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_rabbitmq = load_pilot("opencode_rabbitmq")

MGMT = "http://example.test:15672"
BODY = '{"management_version":"3.8.0","rabbitmq_version":"3.8.0"}'
QUEUE_TEXT = '"queues":[{"name":"orders","messages":5}]'


class RabbitmqTests(PilotCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["http://example.test:15672", "https://example.test"])

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": MGMT}
        with patch("app.checks._http", side_effect=http):
            return opencode_rabbitmq.check_rabbitmq_management_reachable(
                {"hostname": "example.test"}, inputs, self.project)

    def test_overview_marker_confirms_and_no_queue_quoted(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", MGMT + "/api/overview"))
            return 200, {}, BODY + QUEUE_TEXT
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("management_version", result.evidence)
        self.assertNotIn("orders", result.evidence)

    def test_auth_enforced_is_not_found(self):
        result = self._run(lambda m, u, **k: (401, {"WWW-Authenticate": "x"}, "no"))
        self.assertEqual(result.verdict, "not_found")

    def test_wrong_body_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "<html>ui</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(TimeoutError("slow"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
