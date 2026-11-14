"""Pilot acceptance: Password Field Autocomplete Attribute Scan.

One no-follow GET on the page URL, then local pattern analysis: HTML
body with enough matches confirms; too few matches or a non-HTML body
are not_found; redirects and 5xx inconclusive; missing url and
out-of-scope URLs surface as error; matches are counted, capped samples
only in evidence.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_password_autocomplete_attribute_scan as mod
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


class PasswordAutocompleteAttributeScanTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "url": "http://example.test/"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_password_autocomplete_attribute_scan(self._finding(), inputs, self.project)

    def test_confirmed_on_pattern_matches_and_single_request(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  '<!doctype html><html><form><input type="password" name="p"></form></html>'))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        self.assertTrue(all(not f for f in fake.follow_flags))

    def test_too_few_matches_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  '<!doctype html><html><form><input type="password" autocomplete="off" name="p"></form></html>'))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_non_html_body_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "application/json"},
                                  '"plain"'))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_status_matrix(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (302, {"location": "/login"}, ""))).verdict,
            "inconclusive")
        self.assertEqual(
            self._run(_Fake(lambda url: (403, {}, ""))).verdict, "not_found")
        self.assertEqual(
            self._run(_Fake(lambda url: (404, {}, ""))).verdict, "not_found")
        self.assertEqual(
            self._run(_Fake(lambda url: (500, {}, ""))).verdict, "inconclusive")

    def test_missing_url_is_error(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (200, {}, "")), inputs={}).verdict,
            "error")

    def test_out_of_scope_url_is_error(self):
        fake = _Fake(lambda url: (200, {}, ""))
        result = self._run(fake, inputs={"url": "http://evil.test"})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
