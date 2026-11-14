"""Pilot acceptance: exposed .git/config anonymous read.

A standalone check probes <base>/.git/config with one no-follow GET and
confirms only on HTTP 200 plus both repository markers; soft-404 200s
are not_found, redirects inconclusive, 401/403 not_found, 5xx
inconclusive. Scope refusal and missing base_url surface as error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_git_config_exposed as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []
        self.follow_flags = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        self.follow_flags.append(kwargs.get("follow_redirects", True))
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


class GitConfigExposedTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "CONF",
                "kind": "exposure", "value": "example.test/.git/config",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_git_config_exposed(self._finding(), inputs,
                                                self.project)

    def test_confirmed_on_two_markers_and_single_request(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/plain"},
                                  "[core]\n\trepositoryformatversion = 0\n"))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        self.assertTrue(all(not f for f in fake.follow_flags))
        self.assertIn("[core]", result.evidence)
        self.assertNotIn("repositoryformatversion = 0", result.evidence)

    def test_soft_404_html_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  "<!doctype html><html>app shell</html>"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_redirect_is_inconclusive(self):
        fake = _Fake(lambda url: (302, {"location": "/login"}, ""))
        self.assertEqual(self._run(fake).verdict, "inconclusive")

    def test_forbidden_is_not_found(self):
        fake = _Fake(lambda url: (403, {}, ""))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_server_error_is_inconclusive(self):
        fake = _Fake(lambda url: (500, {}, ""))
        self.assertEqual(self._run(fake).verdict, "inconclusive")

    def test_missing_base_url_is_error(self):
        result = self._run(_Fake(lambda url: (200, {}, "")), inputs={})
        self.assertEqual(result.verdict, "error")
        self.assertIn("base_url", result.summary)

    def test_out_of_scope_url_is_error(self):
        fake = _Fake(lambda url: (200, {}, ""))
        result = self._run(fake, inputs={"base_url": "http://evil.test"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope", result.summary)
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
