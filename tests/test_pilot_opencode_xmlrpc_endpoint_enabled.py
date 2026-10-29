"""Pilot acceptance: WordPress XML-RPC endpoint enabled.

One no-follow POST with a fixed system.listMethods document confirms
only on HTTP 200 carrying a methodResponse listing; method entries are
counted, never quoted; HTML fallbacks and non-listing bodies are
not_found; redirects and 5xx inconclusive; missing base_url and
out-of-scope URLs surface as error; exactly one request is sent.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_xmlrpc_endpoint_enabled as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []
        self.methods = []
        self.follow_flags = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        self.methods.append(method)
        self.follow_flags.append(kwargs.get("follow_redirects", True))
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


class XmlrpcEndpointEnabledTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/xmlrpc.php",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {
            "base_url": "http://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_xmlrpc_endpoint_enabled(self._finding(), inputs,
                                                     self.project)

    def _listing(self):
        return ("<?xml version=\"1.0\"?><methodResponse><params>"
                "<param><value><array><data>"
                "<value><string>system.listMethods</string></value>"
                "<value><string>pingback.ping</string></value>"
                "<value><string>wp.getUsersBlogs</string></value>"
                "</data></array></value></param>"
                "</params></methodResponse>")

    def test_confirmed_on_method_response_and_single_post(self):
        fake = _Fake(lambda url: (200,
                                  {"content-type": "text/xml"},
                                  self._listing()))
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.methods, ["POST"])
        self.assertTrue(all(not f for f in fake.follow_flags))
        self.assertIn("method_entries=3", result.evidence)
        self.assertNotIn("system.listMethods", result.summary)
        self.assertNotIn("pingback.ping", result.evidence)

    def test_html_fallback_is_not_found(self):
        fake = _Fake(lambda url: (200, {"content-type": "text/html"},
                                  "<!doctype html><html>not found</html>"))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_fault_response_is_not_found(self):
        fault = ("<?xml version=\"1.0\"?><methodResponse><fault>"
                 "<value><struct><member><name>faultCode</name>"
                 "<value><int>400</int></value></member></struct>"
                 "</value></fault></methodResponse>")
        fake = _Fake(lambda url: (200,
                                  {"content-type": "text/xml"}, fault))
        self.assertEqual(self._run(fake).verdict, "not_found")

    def test_status_matrix(self):
        self.assertEqual(
            self._run(_Fake(lambda url: (301, {"location": "/x"}, ""))).verdict,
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
