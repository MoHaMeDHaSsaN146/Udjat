"""Mocked tests for the opencode Spring-actuator pilot (H1 #1662474).

Mapping names only; env/heapdump contents are never fetched (HEAD only).
No network anywhere - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_actuator = load_pilot("opencode_actuator")

BASE = "https://example.test"
MAPPING = ('{"_links":{"self":{"href":"/actuator"},"env":{"href":"/actuator/env"},'
           '"heapdump":{"href":"/actuator/heapdump"}}}')


class ActuatorTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_actuator.check_spring_actuator_exposure(
                self._finding(), inputs, self.project)

    def test_mapping_json_confirms_and_head_only_for_env(self):
        seen = []

        def http(method, url, **kwargs):
            seen.append((method, url))
            if url.endswith("/actuator"):
                return 200, {}, MAPPING
            self.assertEqual((method, url), ("HEAD", BASE + "/actuator/env"))
            return 200, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("links=[", result.evidence)
        self.assertIn("head-env=200", result.evidence)
        self.assertTrue(all(m in ("GET", "HEAD") for m, _u in seen))
        self.assertEqual(len(seen), 2)  # mapping GET + env HEAD

    def test_mapping_without_any_known_link_is_not_found(self):
        def http(method, url, **kwargs):
            return 200, {}, '{"_links":{"self":{"href":"/actuator"}}}'
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_absent_actuator_is_not_found_and_bounded(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 404, {}, "main app page"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 2)  # both path variants

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
