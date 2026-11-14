"""Pilot acceptance: active mixed content on an HTTPS page.

One no-follow GET (https required): <script>/<iframe> over http:// →
confirmed; only passive img/link http:// → not_found with note; clean →
not_found; error/redirect/rate-limit page → inconclusive; non-https or
missing url → error without a request.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_mixed_content_inclusion as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, code, body):
        self.code = code
        self.body = body
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {self.code}\n\n"))
        return self.code, {}, self.body


ACTIVE = '<html><script src="http://cdn.test/a.js"></script></html>'
PASSIVE = '<html><img src="http://cdn.test/i.png"><link href="http://cdn.test/s.css" rel="stylesheet"></html>'
CLEAN = '<html><script src="https://cdn.test/a.js"></script></html>'


class MixedContentInclusionTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "misconfig", "value": "example.test/shop",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, url="https://example.test/shop"):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_mixed_content_inclusion(
                self._finding(), {"url": url}, self.project)

    def test_confirmed_on_active_mixed_content(self):
        result = self._run(_Fake(200, ACTIVE))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("active_mixed=1", result.evidence)
        self.assertIn("not fetched", result.summary)

    def test_passive_only_is_not_found_with_note(self):
        result = self._run(_Fake(200, PASSIVE))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("passive", result.summary)

    def test_clean_page_is_not_found(self):
        self.assertEqual(self._run(_Fake(200, CLEAN)).verdict, "not_found")

    def test_unavailable_page_is_inconclusive(self):
        for code in (403, 302, 429, 500):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "inconclusive", code)

    def test_http_input_is_error_without_request(self):
        fake = _Fake(200, "")
        result = self._run(fake, url="http://example.test/shop")
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_mixed_content_inclusion(
                self._finding(), {}, self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
