"""Mocked tests for the opencode methods-allow pilot (H1 #8242).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_methods_allow = load_pilot("opencode_methods_allow")

ROOT = "https://example.test"


class MethodsAllowTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": ROOT}
        with patch("app.checks._http", side_effect=http):
            return opencode_methods_allow.check_http_methods_allow_disclosure(
                {"hostname": "example.test"}, inputs, self.project)

    def test_allow_header_confirms_without_state_change(self):
        seen = []

        def http(method, url, **kwargs):
            seen.append(method)
            self.assertEqual((method, url), ("OPTIONS", ROOT))
            return 200, {"Allow": "GET, POST, HEAD"}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(seen, ["OPTIONS"])

    def test_405_with_allow_confirms(self):
        result = self._run(lambda m, u, **k:
                           (405, {"Allow": "GET, POST"}, "method not allowed"))
        self.assertEqual(result.verdict, "confirmed")

    def test_no_allow_header_is_not_found(self):
        result = self._run(lambda m, u, **k: (204, {}, ""))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
