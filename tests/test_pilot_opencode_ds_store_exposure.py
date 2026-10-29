"""Pilot acceptance: .DS_Store exposure.

One no-follow GET: 200 + "Bud1" magic at offset 0 → confirmed without
decoding entries; 200 without magic → not_found; 404/403 → not_found;
302/5xx/429 → inconclusive; missing base_url → error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_ds_store_exposure as mod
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


class DsStoreExposureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/.DS_Store",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_ds_store_exposure(self._finding(), inputs,
                                               self.project)

    def test_confirmed_on_magic_without_decoding(self):
        result = self._run(_Fake(200, "Bud1\x00\x00dir-entries"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("ds_store_magic=present", result.evidence)
        self.assertNotIn("dir-entries", result.evidence)
        self.assertIn("not decoded", result.summary)

    def test_200_without_magic_is_not_found(self):
        result = self._run(_Fake(200, "<html>landing</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_404_and_403_are_not_found(self):
        for code in (404, 403):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "not_found", code)

    def test_redirect_and_500_are_inconclusive(self):
        for code in (302, 500, 429):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "inconclusive", code)

    def test_missing_base_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_ds_store_exposure(self._finding(), {},
                                                 self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
