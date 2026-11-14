"""Pilot acceptance: package.json manifest exposure.

One no-follow GET: 200 + name + dependencies structure → confirmed with
entries unquoted; 200 without → not_found; 404/403 → not_found;
302/5xx/429 → inconclusive; missing base_url → error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_package_manifest_exposure as mod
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


MANIFEST = ('{"name": "internal-tool", "version": "1.0.0", '
            '"dependencies": {"left-pad": "1.3.0"}}')


class PackageManifestExposureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/package.json",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_package_manifest_exposure(self._finding(),
                                                       inputs, self.project)

    def test_confirmed_without_quoting_entries(self):
        result = self._run(_Fake(200, MANIFEST))
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn("left-pad", result.evidence)
        self.assertIn("entries not quoted", result.evidence)
        self.assertIn("not read", result.summary)

    def test_200_without_manifest_structure_is_not_found(self):
        result = self._run(_Fake(200, '{"message": "not found"}'))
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
            result = mod.check_package_manifest_exposure(self._finding(), {},
                                                         self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
