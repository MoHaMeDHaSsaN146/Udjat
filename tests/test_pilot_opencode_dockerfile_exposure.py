"""Pilot acceptance: Dockerfile served from the web root.

One no-follow GET: 200 + FROM first line + further build instructions
→ confirmed without quoting contents; 200 without → not_found; 404/403
→ not_found; 302/5xx/429 → inconclusive; missing base_url → error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_dockerfile_exposure as mod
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


DOCKERFILE = ("FROM node:18\nRUN npm ci\nCOPY . /app\n"
              "ENV DB_PASSWORD=supersecret\nEXPOSE 8080\n")


class DockerfileExposureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/Dockerfile",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_dockerfile_exposure(self._finding(), inputs,
                                                 self.project)

    def test_confirmed_without_quoting_instruction_contents(self):
        result = self._run(_Fake(200, DOCKERFILE))
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn("supersecret", result.evidence)
        self.assertNotIn("node:18", result.evidence)
        self.assertIn("instructions=4", result.evidence)

    def test_200_without_from_line_is_not_found(self):
        result = self._run(_Fake(200, "just some text\nmore text"))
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
            result = mod.check_dockerfile_exposure(self._finding(), {},
                                                   self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
