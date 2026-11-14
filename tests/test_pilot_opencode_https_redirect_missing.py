"""Pilot acceptance: HTTP-to-HTTPS redirect missing.

One no-follow GET on an http:// URL: non-redirect status → confirmed;
30x to https:// → not_found; 30x elsewhere / 429 / 5xx → inconclusive;
https:// input rejected as error before any request.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_https_redirect_missing as mod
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


class HttpsRedirectMissingTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "CONFIG",
                "kind": "misconfig", "value": "example.test/",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, url="http://example.test/"):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_https_redirect_missing(
                self._finding(), {"url": url}, self.project)

    def test_confirmed_when_http_serves_without_upgrade(self):
        fake = _Fake(200, {})
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("without upgrading", result.summary)

    def test_not_found_when_30x_to_https(self):
        result = self._run(_Fake(301, {"location": "https://example.test/"}))
        self.assertEqual(result.verdict, "not_found")

    def test_30x_elsewhere_is_inconclusive(self):
        result = self._run(_Fake(302, {"location": "http://other.test/"}))
        self.assertEqual(result.verdict, "inconclusive")

    def test_404_on_http_still_confirms_no_upgrade(self):
        result = self._run(_Fake(404, {}))
        self.assertEqual(result.verdict, "confirmed")

    def test_500_and_429_are_inconclusive(self):
        for code in (500, 429):
            self.assertEqual(self._run(_Fake(code, {})).verdict,
                             "inconclusive", code)

    def test_https_input_is_error_without_request(self):
        fake = _Fake(200, {})
        result = self._run(fake, url="https://example.test/")
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
