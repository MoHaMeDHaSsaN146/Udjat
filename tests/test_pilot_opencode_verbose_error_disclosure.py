"""Pilot acceptance: verbose error / stack-trace disclosure scan.

One no-follow GET; a strong framework error marker in the body →
confirmed with the marker name in evidence but never surrounding source
lines. Clean 2xx/4xx → not_found; 5xx without a marker and 429 →
inconclusive. Marker matching is case-insensitive.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_verbose_error_disclosure as mod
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


TRACE_BODY = (
    "Traceback (most recent call last):\n"
    '  File "C:\\internal\\secret\\app.py", line 42, in view\n'
    "    raise ValueError('boom')\n"
)


class VerboseErrorDisclosureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "disclosure", "value": "example.test/reports",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_verbose_error_disclosure(
                self._finding(), {"url": "http://example.test/reports"},
                self.project)

    def test_confirmed_on_traceback_without_leaking_source(self):
        result = self._run(_Fake(500, TRACE_BODY))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("traceback (most recent call last)", result.evidence)
        self.assertNotIn("secret", result.evidence)
        self.assertNotIn("app.py", result.evidence)
        self.assertNotIn("app.py", result.summary)

    def test_marker_matching_is_case_insensitive(self):
        result = self._run(_Fake(200, "Fatal ErRoR: something odd"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("fatal error:", result.evidence)

    def test_clean_200_is_not_found(self):
        result = self._run(_Fake(200, "<html>report list</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_500_without_marker_is_inconclusive(self):
        result = self._run(_Fake(500, "internal server error"))
        self.assertEqual(result.verdict, "inconclusive")

    def test_429_is_inconclusive(self):
        result = self._run(_Fake(429, ""))
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_verbose_error_disclosure(
                self._finding(), {}, self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
