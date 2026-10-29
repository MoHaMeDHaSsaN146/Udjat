"""Mocked tests for the opencode Elasticsearch pilot (H1 #2231261).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import scope

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_elasticsearch = load_pilot("opencode_elasticsearch")

ROOT = "http://example.test:9200"
BODY = ('{"name":"node-1","cluster_name":"prod-cluster",'
        '"version":{"number":"7.9.1"}}')
IRRELEVANT = '{"docs":[{"secret":"value"}]}'


class ElasticsearchTests(PilotCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["http://example.test:9200", "https://example.test"])

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": ROOT}
        with patch("app.checks._http", side_effect=http):
            return opencode_elasticsearch.check_elasticsearch_unauth_api(
                {"hostname": "example.test"}, inputs, self.project)

    def test_root_descriptor_confirms(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", ROOT))
            return 200, {"content-type": "application/json"}, BODY
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("prod-cluster", result.evidence)

    def test_auth_enforced_is_not_found(self):
        def http(method, url, **kwargs):
            return 401, {"WWW-Authenticate": "Basic"}, "locked"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("auth-enforced", result.evidence)

    def test_missing_cluster_marker_is_not_found(self):
        def http(method, url, **kwargs):
            return 200, {}, IRRELEVANT
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
