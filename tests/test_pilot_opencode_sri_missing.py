"""Pilot acceptance: Subresource Integrity missing on external assets.

One no-follow GET: cross-origin script/stylesheet without integrity →
confirmed; all external carry integrity → not_found; no external
references → not_found; unavailable page → inconclusive; missing url →
error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_sri_missing as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, code, body):
        self.code = code
        self.body = body

    def __call__(self, method, url, **kwargs):
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {self.code}\n\n"))
        return self.code, {}, self.body


NO_SRI = '<script src="https://cdn.other.test/app.js"></script>'
WITH_SRI = '<script src="https://cdn.other.test/app.js" integrity="sha384-abc"></script>'
SAME_ORIGIN = '<script src="/local.js"></script>'


class SriMissingTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "CLIENT",
                "kind": "misconfig", "value": "example.test/",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_sri_missing(
                self._finding(), {"url": "https://example.test/"},
                self.project)

    def test_confirmed_when_external_asset_lacks_integrity(self):
        result = self._run(_Fake(200, NO_SRI))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("missing_sri=1", result.evidence)
        self.assertIn("not fetched", result.evidence)

    def test_integrity_present_is_not_found(self):
        result = self._run(_Fake(200, WITH_SRI))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("carry integrity", result.summary)

    def test_same_origin_only_is_not_found(self):
        result = self._run(_Fake(200, SAME_ORIGIN))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("no cross-origin", result.summary)

    def test_unavailable_page_is_inconclusive(self):
        for code in (403, 302, 429, 500):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "inconclusive", code)

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_sri_missing(self._finding(), {},
                                           self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
