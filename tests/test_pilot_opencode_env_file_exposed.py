"""Pilot acceptance: exposed .env file anonymous read.

One no-follow GET confirms only on HTTP 200, non-HTML body, and at
least three KEY= assignment lines; values never appear in evidence.
HTML fallbacks and 401/403/404 are not_found; redirects and 5xx are
inconclusive; missing base_url is error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_env_file_exposed as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


ENV_BODY = "APP_KEY=base64:SUPERSECRETVALUE\nDB_PASSWORD=hunter2SECRET\nAPP_ENV=production\n"


class EnvFileExposedTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/.env",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "https://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_env_file_exposed(self._finding(), inputs,
                                              self.project)

    def test_confirmed_on_three_keys_and_values_never_leak(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/plain"},
                                  ENV_BODY))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("key_lines=3", result.evidence)
        self.assertIn("APP_KEY", result.evidence)
        self.assertNotIn("SUPERSECRETVALUE", result.evidence)
        self.assertNotIn("hunter2SECRET", result.evidence)
        self.assertNotIn("base64", result.summary)

    def test_html_fallback_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  "<!doctype html><html>not found</html>"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_two_key_lines_is_not_found(self):
        fake = _Fake(lambda url: (200, {}, "FOO=1\nBAR=2\n"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_404_is_not_found_and_redirect_inconclusive(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (404, {}, ""))).verdict, "not_found")
        self.assertEqual(
            self._run(_Fake(lambda url: (301, {"location": "/x"}, ""))).verdict,
            "inconclusive")

    def test_500_is_inconclusive(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (500, {}, ""))).verdict, "inconclusive")

    def test_missing_base_url_is_error(self):
        self.assertEqual(self._run(_Fake(lambda url: (200, {}, "")),
                                   inputs={}).verdict, "error")


if __name__ == "__main__":
    unittest.main()
