"""Pilot acceptance: weak HSTS policy (short max-age).

One no-follow GET (https required): present max-age below 180 days →
confirmed; max-age without directive → confirmed; header absent →
not_found with the headers-check note; sufficient max-age → not_found
(+ includeSubDomains note); unavailable page → inconclusive; non-https
or missing url → error without a request.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_hsts_weak_policy as mod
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


class HstsWeakPolicyTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "CONFIG",
                "kind": "misconfig", "value": "example.test/",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, url="https://example.test/"):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_hsts_weak_policy(self._finding(), {"url": url},
                                              self.project)

    def test_confirmed_on_short_max_age(self):
        result = self._run(_Fake(200, {
            "strict-transport-security": "max-age=3000"}))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("max-age=3000", result.summary)

    def test_header_without_max_age_is_confirmed(self):
        result = self._run(_Fake(200, {
            "strict-transport-security": "includeSubDomains"}))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("without a max-age", result.summary)

    def test_absent_header_is_not_found_with_note(self):
        result = self._run(_Fake(200, {}))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("missing-headers baseline", result.summary)

    def test_strong_policy_is_not_found_with_isub_note(self):
        result = self._run(_Fake(200, {
            "strict-transport-security": "max-age=31536000"}))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("includeSubDomains absent", result.summary)

    def test_unavailable_page_is_inconclusive(self):
        for code in (403, 302, 429, 500):
            self.assertEqual(self._run(_Fake(code, {})).verdict,
                             "inconclusive", code)

    def test_http_input_is_error_without_request(self):
        fake = _Fake(200, {})
        result = self._run(fake, url="http://example.test/")
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
