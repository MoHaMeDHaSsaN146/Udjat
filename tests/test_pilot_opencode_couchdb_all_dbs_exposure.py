"""Pilot acceptance: CouchDB _all_dbs anonymous database-name listing.

One no-follow GET confirms only on HTTP 200 with a JSON array of
strings; database names are counted but never quoted; HTML fallbacks,
non-array bodies, 401/403 and 404 are not_found; redirects and 5xx are
inconclusive; missing base_url and out-of-scope URLs surface as error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_couchdb_all_dbs_exposure as mod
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


class CouchdbAllDbsExposureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/_all_dbs",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_couchdb_all_dbs_exposure(
                self._finding(), inputs, self.project)

    def test_confirmed_on_json_array_and_names_never_leak(self):
        fake = _Fake(lambda url: (200,
                                  {"content-type": "application/json"},
                                  '["_users","customers_prod"]'))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        self.assertTrue(all(not f for f in fake.follow_flags))
        self.assertIn("dbs=2", result.evidence)
        self.assertNotIn("customers_prod", result.evidence)
        self.assertNotIn("customers_prod", result.summary)
        self.assertNotIn("_users", result.evidence)

    def test_html_fallback_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  "<!doctype html><html>app shell</html>"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_non_array_json_is_not_found(self):
        fake = _Fake(lambda url: (200,
                                  {"content-type": "application/json"},
                                  '{"error": "not_found"}'))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_empty_array_is_not_found(self):
        fake = _Fake(lambda url: (200,
                                  {"content-type": "application/json"},
                                  "[]"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_status_matrix(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (302, {"location": "/x"}, ""))).verdict,
            "inconclusive")
        self.assertEqual(
            self._run(_Fake(lambda url: (401, {}, ""))).verdict, "not_found")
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
