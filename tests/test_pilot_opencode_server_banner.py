"""Mocked tests for the opencode server-banner pilot (H1 #215372).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_server_banner = load_pilot("opencode_server_banner")

ROOT = "https://example.test"


class ServerBannerTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": ROOT}
        with patch("app.checks._http", side_effect=http):
            return opencode_server_banner.check_server_banner_version_disclosure(
                {"hostname": "example.test"}, inputs, self.project)

    def test_version_token_confirms(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", ROOT))
            return 200, {"Server": "Apache/2.4.6 (CentOS) OpenSSL/1.0.1e-fips"}, "page"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("Apache/2.4.6", result.evidence)

    def test_generic_banner_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {"Server": "cloudflare"}, "page"))
        self.assertEqual(result.verdict, "not_found")

    def test_absent_header_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "page"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
