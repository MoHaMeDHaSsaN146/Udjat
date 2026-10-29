"""Pilot acceptance: JSONP callback endpoint reflection.

Two no-follow GETs (baseline + canary callback): JS/JSON content type
with body starting with the canary → confirmed; reflected in a non-JS
type → not_found; no reflection → not_found; unavailable endpoint →
inconclusive; exactly two requests; missing url → error.
"""
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_jsonp_endpoint as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.urls = []

    def __call__(self, method, url, **kwargs):
        self.urls.append(url)
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


def _callback_of(url):
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    return q.get("callback", [""])[0]


class JsonpEndpointTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "CONFIG",
                "kind": "misconfig", "value": "example.test/api/user",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _inputs(self):
        return {"url": "http://example.test/api/user", "param": "callback"}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_jsonp_endpoint(self._finding(), self._inputs(),
                                            self.project)

    def test_confirmed_when_canary_wrapped_in_js_response(self):
        def responder(url):
            cb = _callback_of(url)
            if cb:
                return 200, {"content-type": "application/javascript; charset=utf-8"}, cb + "({...})"
            return 200, {"content-type": "application/json"}, '{"id":1}'
        fake = _Fake(responder)
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.urls), 2)

    def test_reflection_in_non_js_type_is_not_found(self):
        def responder(url):
            cb = _callback_of(url)
            return 200, {"content-type": "text/html"}, (cb + " hi" if cb else "<html></html>")
        result = self._run(_Fake(responder))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("content type", result.summary)

    def test_no_reflection_is_not_found(self):
        result = self._run(_Fake(
            lambda url: (200, {"content-type": "application/json"}, '{"id":1}')))
        self.assertEqual(result.verdict, "not_found")

    def test_unavailable_endpoint_is_inconclusive(self):
        result = self._run(_Fake(lambda url: (403, {}, "")))
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(
                lambda url: (200, {}, ""))):
            result = mod.check_jsonp_endpoint(self._finding(), {},
                                              self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
