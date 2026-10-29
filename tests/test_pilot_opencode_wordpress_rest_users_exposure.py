"""Pilot acceptance: WordPress REST API users endpoint anonymous listing.

One no-follow GET confirms only on HTTP 200 with a JSON array of objects
carrying id+slug; identities are counted but never quoted; HTML
fallbacks, non-user arrays, 401/403 and 404 are not_found; redirects and
5xx inconclusive; missing base_url and out-of-scope URLs surface as
error.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_wordpress_rest_users_exposure as mod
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


class WordpressRestUsersExposureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure",
                "value": "example.test/wp-json/wp/v2/users",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_wordpress_rest_users_exposure(
                self._finding(), inputs, self.project)

    def test_confirmed_on_user_objects_and_identities_never_leak(self):
        fake = _Fake(lambda url: (200,
                                  {"content-type": "application/json"},
                                  '[{"id":1,"slug":"admin"},'
                                  '{"id":2,"slug":"editor"}]'))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        self.assertTrue(all(not f for f in fake.follow_flags))
        self.assertIn("users=2", result.evidence)
        self.assertNotIn("admin", result.evidence)
        self.assertNotIn("admin", result.summary)
        self.assertNotIn("editor", result.evidence)

    def test_html_fallback_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  "<!doctype html><html>app shell</html>"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_array_without_slug_fields_is_not_found(self):
        fake = _Fake(lambda url: (200,
                                  {"content-type": "application/json"},
                                  '[{"id":1,"title":"post"}]'))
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
            self._run(_Fake(lambda url: (403, {}, ""))).verdict, "not_found")
        self.assertEqual(
            self._run(_Fake(lambda url: (404, {}, ""))).verdict, "not_found")
        self.assertEqual(
            self._run(_Fake(lambda url: (500, {}, ""))).verdict, "inconclusive")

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
