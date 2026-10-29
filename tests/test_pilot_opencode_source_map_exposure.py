"""Pilot acceptance: source-map file exposure.

One no-follow GET: 200 + full structure markers → confirmed; 200
without → not_found; 404/403 → not_found; 302 → inconclusive;
500 → inconclusive; missing url → error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_source_map_exposure as mod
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


MAP_BODY = '{"version":3,"sources":["app.ts"],"mappings":"AAAA"}'


class SourceMapExposureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/app.js.map",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_source_map_exposure(
                self._finding(),
                {"url": "http://example.test/app.js.map"}, self.project)

    def test_confirmed_on_full_structure_without_quoting_sources(self):
        result = self._run(_Fake(200, MAP_BODY))
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn("app.ts", result.evidence)
        self.assertIn("not quoted", result.evidence)

    def test_200_without_structure_is_not_found(self):
        result = self._run(_Fake(200, "<html>not found</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_404_and_403_are_not_found(self):
        for code in (404, 403):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "not_found", code)

    def test_redirect_and_500_are_inconclusive(self):
        for code in (302, 500, 429):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "inconclusive", code)

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_source_map_exposure(self._finding(), {},
                                                   self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
