"""Pilot acceptance: XPath injection error-based differential probe.

Two no-follow GETs: inert alphanumeric canary, then canary + single
quote. Confirmed only when the quoted response carries a strong XPath
error signature absent from the baseline; baseline already erroring →
inconclusive; neither → not_found; 429 → inconclusive. Exactly two
requests, no data extraction.
"""
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_xpath_injection as mod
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


def _value_of(url):
    return urllib.parse.parse_qs(
        urllib.parse.urlsplit(url).query).get("q", [""])[0]


class XPathInjectionTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INPVAL",
                "kind": "injection", "value": "example.test/search?q",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _inputs(self):
        return {"url": "http://example.test/search?q=books", "param": "q"}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_xpath_injection(self._finding(), self._inputs(),
                                             self.project)

    def test_confirmed_when_quote_elicits_xpath_error_only(self):
        def responder(url):
            if _value_of(url).endswith("'"):
                return 500, {}, "<error>XPath parse error: unexpected token"
            return 200, {}, "<results>ok</results>"
        fake = _Fake(responder)
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.urls), 2)
        self.assertTrue(_value_of(fake.urls[0]).isalnum())
        self.assertTrue(_value_of(fake.urls[1]).endswith("'"))
        self.assertIn("no data extraction", result.evidence)

    def test_not_found_when_neither_response_signs(self):
        result = self._run(_Fake(lambda url: (200, {}, "<results>ok</results>")))
        self.assertEqual(result.verdict, "not_found")

    def test_baseline_already_erroring_is_inconclusive(self):
        body = "XPath syntax error near token"
        result = self._run(_Fake(lambda url: (200, {}, body)))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("baseline", result.summary)

    def test_rate_limit_is_inconclusive(self):
        result = self._run(_Fake(lambda url: (429, {}, "")))
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_param_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(
                lambda url: (200, {}, ""))):
            result = mod.check_xpath_injection(self._finding(), {},
                                               self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
