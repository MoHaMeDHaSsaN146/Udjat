"""Mocked tests for the opencode Docker-registry pilot (H1 #179103).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import scope

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_docker_registry = load_pilot("opencode_docker_registry")

REG = "https://example.test:5000"


class DockerRegistryTests(PilotCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["https://example.test:5000", "https://example.test"])

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": REG}
        with patch("app.checks._http", side_effect=http):
            return opencode_docker_registry.check_docker_registry_v2_anonymous(
                {"hostname": "example.test"}, inputs, self.project)

    def test_v2_marker_header_confirms(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", REG + "/v2/"))
            return 200, {"Docker-Distribution-Api-Version": "registry/2.0"}, "{}"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("registry/2.0", result.evidence)

    def test_auth_enforced_is_not_found(self):
        result = self._run(lambda m, u, **k: (401, {"WWW-Authenticate": "Bearer"}, "no"))
        self.assertEqual(result.verdict, "not_found")

    def test_missing_marker_header_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "other server"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
