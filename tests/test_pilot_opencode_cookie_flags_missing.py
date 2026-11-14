"""Pilot acceptance: session cookie attribute hygiene.

One no-follow GET; a cookie missing HttpOnly (or Secure on HTTPS) →
confirmed; SameSite-only gaps are notes (not_found with note); no
Set-Cookie → not_found; error/redirect pages → inconclusive. Cookie
values never appear in evidence or summary.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_cookie_flags_missing as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, code, hdrs):
        self.code = code
        self.hdrs = hdrs

    def __call__(self, method, url, **kwargs):
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {self.code}\n\n"))
        return self.code, self.hdrs, ""


class CookieFlagsMissingTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "SESS",
                "kind": "misconfig", "value": "example.test/account",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, code, hdrs, url="https://example.test/account"):
        with patch.object(checks, "_http", side_effect=_Fake(code, hdrs)):
            return mod.check_cookie_flags_missing(
                self._finding(), {"url": url}, self.project)

    def test_confirmed_on_https_cookie_without_flags(self):
        result = self._run(200, {"set-cookie":
                                 "session=SECRETCOOKIE123; path=/"})
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("missing Secure", result.summary)
        self.assertIn("missing HttpOnly", result.summary)
        self.assertIn("session", result.evidence)
        self.assertNotIn("SECRETCOOKIE123", result.evidence)
        self.assertNotIn("SECRETCOOKIE123", result.summary)

    def test_not_found_when_hard_flags_present(self):
        result = self._run(200, {"set-cookie":
                                 "session=abc; Secure; HttpOnly; SameSite=Lax"})
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("hard attributes", result.summary)

    def test_samesite_only_gap_is_note_not_confirm(self):
        result = self._run(200, {"set-cookie":
                                 "session=abc; Secure; HttpOnly"})
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("SameSite", result.summary)

    def test_no_set_cookie_is_not_found(self):
        result = self._run(200, {})
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("no Set-Cookie", result.summary)

    def test_plain_http_skips_secure_requirement(self):
        result = self._run(200, {"set-cookie": "session=abc; HttpOnly"},
                           url="http://example.test/account")
        self.assertEqual(result.verdict, "not_found")

    def test_error_and_redirect_pages_are_inconclusive(self):
        for code in (401, 403, 302, 429, 500):
            self.assertEqual(self._run(code, {}).verdict, "inconclusive", code)

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, {})):
            result = mod.check_cookie_flags_missing(
                self._finding(), {}, self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
