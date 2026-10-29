"""Pilot acceptance: nginx stub_status Anonymous Access.

One no-follow GET confirms only on HTTP 200 plus at least 2 of
2 structural markers (non-HTML bodies only); a markerless 200 is
not_found; 401/403 and 404 are not_found; redirects and 5xx are
inconclusive; missing base_url and out-of-scope URLs surface as error;
no response data appears in evidence beyond marker names.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_nginx_stub_status_anonymous_access as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []
        self.follow_flags = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        self.follow_flags.append(kwargs.get("follow_redirects", True))
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


class NginxStubStatusAnonymousAccessTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/nginx_status",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_nginx_stub_status_anonymous_access(self._finding(), inputs, self.project)

    def test_confirmed_on_markers_and_single_request(self):
        body = 'Active connections\\naccepts handled requests\\n'
        fake = _Fake(lambda url: (200, {"content-type": 'text/plain'}, body))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        self.assertTrue(all(not f for f in fake.follow_flags))

    def test_no_response_data_in_evidence(self):
        body = 'Active connections\\naccepts handled requests\\n' + "\nSECRETROW=sup3rsecretvalue"
        fake = _Fake(lambda url: (200, {"content-type": 'text/plain'}, body))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertNotIn("sup3rsecretvalue", result.evidence)
        self.assertNotIn("sup3rsecretvalue", result.summary)

    def test_markerless_200_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/plain"},
                                  "benign body without markers"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_html_fallback_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  "<!doctype html><html>app shell</html>"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_status_matrix(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (302, {"location": "/login"}, ""))).verdict,
            "inconclusive")
        self.assertEqual(
            self._run(_Fake(lambda url: (403, {}, ""))).verdict, "not_found")
        self.assertEqual(
            self._run(_Fake(lambda url: (404, {}, ""))).verdict, "not_found")
        self.assertEqual(
            self._run(_Fake(lambda url: (503, {}, ""))).verdict, "inconclusive")

    def test_missing_base_url_is_error(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (200, {}, "")), inputs={}).verdict,
            "error")

    def test_out_of_scope_url_is_error(self):
        fake = _Fake(lambda url: (200, {}, ""))
        result = self._run(fake, inputs={"base_url": "http://evil.test"})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
