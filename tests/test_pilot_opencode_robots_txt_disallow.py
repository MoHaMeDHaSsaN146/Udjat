"""Pilot acceptance: robots.txt sensitive Disallow disclosure.

One no-follow GET: 200 + sensitive disallow path → confirmed (count +
sampled paths, listed resources never fetched); clean robots.txt →
not_found; 404 → not_found; 302/5xx/429 → inconclusive; missing
base_url → error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_robots_txt_disallow as mod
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


CLEAN = "User-agent: *\nDisallow: /search\nDisallow: /cart\n"
SENSITIVE = "User-agent: *\nDisallow: /admin/\nDisallow: /backup.sql\n"


class RobotsTxtDisallowTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "disclosure", "value": "example.test/robots.txt",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_robots_txt_disallow(self._finding(), inputs,
                                                 self.project)

    def test_confirmed_on_sensitive_disallow_entries(self):
        result = self._run(_Fake(200, SENSITIVE))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("sensitive_matches=2", result.evidence)
        self.assertIn("not fetched", result.summary)

    def test_clean_robots_is_not_found(self):
        result = self._run(_Fake(200, CLEAN))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("without sensitive-area", result.summary)

    def test_404_is_not_found(self):
        self.assertEqual(self._run(_Fake(404, "")).verdict, "not_found")

    def test_redirect_and_500_are_inconclusive(self):
        for code in (302, 500, 429):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "inconclusive", code)

    def test_missing_base_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_robots_txt_disallow(self._finding(), {},
                                                   self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
