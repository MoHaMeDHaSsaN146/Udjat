"""Mocked tests for the opencode .DS_Store pilot (H1 #142549).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_ds_store = load_pilot("opencode_ds_store")

BASE = "https://example.test"
STORE = "Bud1" + ("entry-names-payload" * 40)


class DsStoreTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_ds_store.check_ds_store_file_exposed(
                {"hostname": "example.test"}, inputs, self.project)

    def test_magic_marker_confirms_without_entry_names(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BASE + "/.DS_Store"))
            return 200, {}, STORE
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("magic=Bud1", result.evidence)
        self.assertNotIn("entry-names-payload", result.evidence)

    def test_absent_file_is_not_found(self):
        result = self._run(lambda m, u, **k: (404, {}, "app page"))
        self.assertEqual(result.verdict, "not_found")

    def test_wrong_magic_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "PlS1-corrupt"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
