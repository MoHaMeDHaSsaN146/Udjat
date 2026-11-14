"""Mocked tests for the opencode parameter-pollution pilot (H1 #298265).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_hpp = load_pilot("opencode_hpp")

URL = "https://example.test/search?x=1"


class HppTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": URL}
        with patch("app.checks._http", side_effect=http):
            return opencode_hpp.check_http_parameter_pollution(
                {"hostname": "example.test"}, inputs, self.project)

    def test_separator_collision_confirms_on_canary_b_only(self):
        def http(method, url, **kwargs):
            if url.endswith("param=canaryA"):
                return 200, {}, "results for canaryA"
            self.assertTrue(url.endswith("param=canaryA;canaryB"))
            return 200, {}, "results for canaryB"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")

    def test_no_baseline_reflection_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "static page"))
        self.assertEqual(result.verdict, "not_found")

    def test_separator_respected_is_not_found(self):
        def http(method, url, **kwargs):
            if url.endswith("param=canaryA"):
                return 200, {}, "echo canaryA"
            return 200, {}, "echo canaryA;canaryB"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_bounded_to_two_requests(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 200, {}, "echo canaryA"
        self._run(http)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
