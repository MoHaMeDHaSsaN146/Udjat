"""Pilot acceptance: missing response security headers.

One no-follow GET; >=2 missing checked headers on a served page →
confirmed, exactly 1 → inconclusive, 0 → not_found. 401/403/429/3xx/5xx
are inconclusive (error pages prove nothing). HSTS only counts on HTTPS.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_security_headers_missing as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, code, hdrs):
        self.code = code
        self.hdrs = hdrs
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {self.code}\n\n"))
        return self.code, self.hdrs, ""


FULL = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "strict-transport-security": "max-age=31536000",
}


class SecurityHeadersMissingTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "CONFIG",
                "kind": "misconfig", "value": "example.test/",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, url="http://example.test/"):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_security_headers_missing(
                self._finding(), {"url": url}, self.project)

    def test_confirmed_when_two_headers_missing(self):
        fake = _Fake(200, {"x-frame-options": "DENY"})
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("Content-Security-Policy", result.summary)
        self.assertIn("X-Content-Type-Options", result.summary)
        self.assertEqual(len(fake.calls), 1)

    def test_not_found_when_all_present_https(self):
        self.assertEqual(self._run(_Fake(200, dict(FULL)),
                                   url="https://example.test/").verdict,
                         "not_found")

    def test_single_gap_is_inconclusive(self):
        hdrs = dict(FULL)
        del hdrs["x-content-type-options"]
        self.assertEqual(self._run(_Fake(200, hdrs)).verdict, "inconclusive")

    def test_hsts_only_counted_on_https(self):
        hdrs = dict(FULL)
        del hdrs["strict-transport-security"]
        # http: HSTS ignored -> all present
        self.assertEqual(self._run(_Fake(200, hdrs)).verdict, "not_found")
        # https: HSTS missing counts
        result = self._run(_Fake(200, hdrs), url="https://example.test/")
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("Strict-Transport-Security", result.summary)

    def test_frame_ancestors_in_csp_satisfies_frame_check(self):
        hdrs = {k: v for k, v in FULL.items() if k != "x-frame-options"}
        self.assertEqual(self._run(_Fake(200, hdrs)).verdict, "not_found")

    def test_error_pages_are_inconclusive(self):
        for code in (401, 403, 302, 429, 500):
            self.assertEqual(self._run(_Fake(code, {})).verdict,
                             "inconclusive", code)

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, {})):
            result = mod.check_security_headers_missing(
                self._finding(), {}, self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
