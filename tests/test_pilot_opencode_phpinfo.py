"""Mocked tests for the opencode phpinfo pilot (H1 #907701).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_phpinfo = load_pilot("opencode_phpinfo")

BASE = "https://example.test"
PAGE = "<html><head><title>phpinfo()</title></head><body>PHP Version 7.4.3 more"
SECRET = "SERVER[SECRET]=topsecret"


class PhpinfoTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_phpinfo.check_phpinfo_page_exposed(
                {"hostname": "example.test"}, inputs, self.project)

    def test_version_line_confirms_and_secret_not_quoted(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BASE + "/phpinfo.php"))
            return 200, {}, PAGE + SECRET
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("PHP Version 7.4.3", result.evidence)
        self.assertNotIn("topsecret", result.evidence)

    def test_absent_script_is_not_found(self):
        def http(method, url, **kwargs):
            return 404, {}, "app page"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_secondary_path_used_when_first_absent(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            if url == BASE + "/info.php":
                return 200, {}, PAGE
            return 404, {}, "page"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(calls, [BASE + "/phpinfo.php", BASE + "/info.php"])

    def test_scope_refusal_before_request(self):
        result = self._run(lambda m, u, **k: self.fail("no request"),
                           {"url": "https://foreign.test"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
