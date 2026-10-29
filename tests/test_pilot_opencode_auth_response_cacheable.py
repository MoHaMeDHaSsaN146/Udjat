"""Pilot acceptance: authenticated response without anti-caching headers.

One no-follow GET with optional session cookie: Set-Cookie present and
no Cache-Control no-store/private / Pragma no-cache → confirmed with
the cookie NAME only; properly marked response → not_found; no
Set-Cookie → not_found; unavailable page → inconclusive; cookie value
never appears in evidence; missing url → error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_auth_response_cacheable as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, code, hdrs):
        self.code = code
        self.hdrs = hdrs
        self.header_log = []

    def __call__(self, method, url, **kwargs):
        self.header_log.append(kwargs.get("headers") or {})
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {self.code}\n\n"))
        return self.code, self.hdrs, ""


class AuthResponseCacheableTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "misconfig", "value": "example.test/dashboard",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "url": "https://example.test/dashboard",
            "cookie": "session=SECRETVALUE123"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_auth_response_cacheable(self._finding(), inputs,
                                                     self.project)

    def test_confirmed_when_cookie_set_without_cache_headers(self):
        fake = _Fake(200, {"set-cookie": "session=SECRETVALUE123; Path=/"})
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn("SECRETVALUE123", result.evidence)
        self.assertNotIn("SECRETVALUE123", result.summary)
        self.assertIn("set_cookie_name=session", result.evidence)
        self.assertEqual(fake.header_log[0].get("Cookie"),
                         "session=SECRETVALUE123")

    def test_no_store_cache_control_is_not_found(self):
        result = self._run(_Fake(200, {
            "set-cookie": "sid=abc; HttpOnly",
            "cache-control": "private, no-store"}))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("anti-caching", result.summary)

    def test_pragma_no_cache_is_not_found(self):
        result = self._run(_Fake(200, {
            "set-cookie": "sid=abc", "pragma": "no-cache"}))
        self.assertEqual(result.verdict, "not_found")

    def test_no_set_cookie_is_not_found(self):
        result = self._run(_Fake(200, {"cache-control": "public"}))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("sets no cookie", result.summary)

    def test_unavailable_page_is_inconclusive(self):
        for code in (403, 302, 429, 500):
            self.assertEqual(self._run(_Fake(code, {})).verdict,
                             "inconclusive", code)

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, {})):
            result = mod.check_auth_response_cacheable(self._finding(), {},
                                                       self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
