"""Mocked tests for the opencode Swagger-UI pilot (H1 #1736466).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_swagger = load_pilot("opencode_swagger")

BASE = "https://example.test"
UI = '<html><title>Swagger UI</title><div id="swagger-ui"></div>'
LOADED_SPEC_PARAM = "configUrl=https://evil.example/spec.json"


class SwaggerTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_swagger.check_swagger_ui_exposed(
                {"hostname": "example.test"}, inputs, self.project)

    def test_ui_marker_confirms_with_no_param_appended(self):
        seen = []

        def http(method, url, **kwargs):
            seen.append(url)
            return 200, {}, UI
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertTrue(all("?configUrl" not in u and LOADED_SPEC_PARAM not in u
                            for u in seen))

    def test_auth_refusal_is_not_found(self):
        result = self._run(lambda m, u, **k: (401, {}, "login"))
        self.assertEqual(result.verdict, "not_found")

    def test_no_marker_after_fallback_is_not_found(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 404, {}, "app page"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 2)

    def test_scope_refusal_before_request(self):
        result = self._run(lambda m, u, **k: self.fail("no request"),
                           {"url": "https://foreign.test"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
