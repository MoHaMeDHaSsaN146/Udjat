"""Mocked tests for the opencode Solr-admin pilot (H1 #822002).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import scope

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_solr_admin = load_pilot("opencode_solr_admin")

BASE = "http://example.test:8983"
UI = "<html><title>Solr Admin</title><body>cores panel"
CORE_DATA = '"handle_select":true,"collection":"core-collection"'


class SolrAdminTests(PilotCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["http://example.test:8983", "https://example.test"])

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_solr_admin.check_solr_admin_panel_reachable(
                {"hostname": "example.test"}, inputs, self.project)

    def test_admin_ui_confirms_without_core_data(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BASE + "/solr/"))
            return 200, {}, UI + CORE_DATA
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("markers", result.evidence)
        self.assertNotIn("core-collection", result.evidence)

    def test_auth_enforced_is_not_found(self):
        result = self._run(lambda m, u, **k: (401, {"WWW-Authenticate": "x"}, "no"))
        self.assertEqual(result.verdict, "not_found")

    def test_fallback_admin_path_used(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            if url == BASE + "/solr/admin/":
                return 200, {}, UI
            return 404, {}, "root"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
