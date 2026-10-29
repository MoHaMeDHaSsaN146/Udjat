"""Mocked tests for the opencode reflected-file-download pilot (H1 #158505).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_rfd = load_pilot("opencode_rfd")

URL = "https://example.test/api/v1/targets"


class RfdTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": URL}
        with patch("app.checks._http", side_effect=http):
            return opencode_rfd.check_response_file_download_json(
                {"hostname": "example.test"}, inputs, self.project)

    def test_reflected_json_confirms_without_injection(self):
        def http(method, url, **kwargs):
            self.assertEqual(method, "GET")
            self.assertIn("name=opencode-rfd-canary.json", url)
            return (200, {"Content-Type": "application/json"},
                    "notes for opencode-rfd-canary")
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")

    def test_no_reflection_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {"Content-Type": "application/json"}, '{}'))
        self.assertEqual(result.verdict, "not_found")

    def test_non_download_media_type_is_not_found(self):
        result = self._run(lambda m, u, **k:
                           (200, {"Content-Type": "text/html"},
                            "opencode-rfd-canary page"))
        self.assertEqual(result.verdict, "not_found")

    def test_scope_refusal_before_request(self):
        result = self._run(lambda m, u, **k: self.fail("no request"),
                           {"url": "https://foreign.test/api"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
