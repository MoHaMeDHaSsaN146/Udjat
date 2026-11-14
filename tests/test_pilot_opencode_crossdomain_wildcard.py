"""Pilot acceptance: crossdomain.xml wildcard trust.

One no-follow GET: 200 + allow-access-from domain="*" → confirmed; a
policy without the wildcard → not_found; 404 → not_found; 302/5xx/429
→ inconclusive; missing base_url → error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_crossdomain_wildcard as mod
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


WILDCARD = '<cross-domain-policy><allow-access-from domain="*" /></cross-domain-policy>'
RESTRICTED = '<cross-domain-policy><allow-access-from domain="example.test" /></cross-domain-policy>'


class CrossdomainWildcardTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "CONFIG",
                "kind": "misconfig", "value": "example.test/crossdomain.xml",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_crossdomain_wildcard(self._finding(), inputs,
                                                  self.project)

    def test_confirmed_on_wildcard_grant(self):
        result = self._run(_Fake(200, WILDCARD))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("any origin", result.summary)
        self.assertIn("no cross-domain request attempted", result.evidence)

    def test_restricted_policy_is_not_found(self):
        result = self._run(_Fake(200, RESTRICTED))
        self.assertEqual(result.verdict, "not_found")

    def test_404_is_not_found(self):
        self.assertEqual(self._run(_Fake(404, "")).verdict, "not_found")

    def test_redirect_and_500_are_inconclusive(self):
        for code in (302, 500, 429):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "inconclusive", code)

    def test_missing_base_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_crossdomain_wildcard(self._finding(), {},
                                                    self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
