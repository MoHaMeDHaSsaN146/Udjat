"""Pilot acceptance: horizontal resource reachability (IDOR probe).

Two no-follow GETs under one session, status codes only. Both 2xx →
confirmed (reachability signal, bodies ignored by design); second
resource 401/403/404 → not_found; dead baseline or 5xx/redirect on the
second resource → inconclusive. Out-of-scope URLs → error without any
request.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_idor_reachability as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []
        self.header_log = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        self.header_log.append(kwargs.get("headers") or {})
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


class IdoorReachabilityTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "AUTHZ",
                "kind": "authz", "value": "example.test/api/orders/42",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _inputs(self):
        return {"url_a": "http://example.test/api/orders/1",
                "url_b": "http://example.test/api/orders/42",
                "cookie": "session=abc"}

    def _run(self, fake, inputs=None):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_idor_reachability(self._finding(),
                                               inputs or self._inputs(),
                                               self.project)

    def test_confirmed_when_both_resources_2xx(self):
        fake = _Fake(lambda url: (200, {}, "SECRET-ORDER-DETAILS"))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 2)
        self.assertNotIn("SECRET-ORDER-DETAILS", result.evidence)
        self.assertIn("bodies ignored", result.evidence)
        self.assertTrue(all(h.get("Cookie") == "session=abc"
                            for h in fake.header_log))

    def test_not_found_when_second_resource_forbidden(self):
        def responder(url):
            return (200, {}, "") if url.endswith("/1") else (403, {}, "")
        self.assertEqual(self._run(_Fake(responder)).verdict, "not_found")

    def test_not_found_when_second_resource_missing(self):
        def responder(url):
            return (200, {}, "") if url.endswith("/1") else (404, {}, "")
        self.assertEqual(self._run(_Fake(responder)).verdict, "not_found")

    def test_dead_baseline_is_inconclusive(self):
        def responder(url):
            return (401, {}, "") if url.endswith("/1") else (200, {}, "")
        result = self._run(_Fake(responder))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("baseline", result.summary)

    def test_second_5xx_is_inconclusive(self):
        def responder(url):
            return (200, {}, "") if url.endswith("/1") else (500, {}, "")
        self.assertEqual(self._run(_Fake(responder)).verdict, "inconclusive")

    def test_out_of_scope_url_b_is_error_without_requests(self):
        fake = _Fake(lambda url: (200, {}, ""))
        inputs = self._inputs()
        inputs["url_b"] = "http://evil.test/api/orders/42"
        result = self._run(fake, inputs)
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])

    def test_missing_urls_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(
                lambda url: (200, {}, ""))):
            result = mod.check_idor_reachability(self._finding(), {},
                                                 self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
