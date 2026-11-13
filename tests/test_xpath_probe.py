"""XPath injection: an error differential, never a guessed verdict."""

import unittest
from unittest.mock import patch

from app import checks
from test_regressions import ProjectCase


class XPathProbeTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.finding = {"hostname": "example.test", "endpoint_path": "/search"}
        self.inputs = {"url": "http://example.test/search?genre=horror",
                       "param": "genre"}

    def _run(self, baseline, quoted, code_a=200, code_b=200):
        responses = iter([(code_a, {"content-type": "text/html"}, baseline),
                          (code_b, {"content-type": "text/html"}, quoted)])

        def fake_http(method, url, **kwargs):
            self.assertEqual(method, "GET")
            self.assertIn("genre=", url)
            return next(responses)

        with patch.object(checks, "_http", fake_http):
            return checks.check_xpath_injection(
                self.finding, self.inputs, self.project)

    def test_quote_only_signal_is_confirmed(self):
        result = self._run(
            "Resident Evil, Underworld",
            "Warning: XPathException: Invalid XPath expression")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("quoted_signatures=2", result.evidence)

    def test_clean_pair_is_not_found(self):
        result = self._run("Resident Evil, Underworld",
                           "Resident Evil, Underworld")
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("no XPath error signature", result.summary)

    def test_baseline_error_cannot_be_attributed_to_the_quote(self):
        result = self._run("XPath parse error: bad expression",
                           "XPath parse error: bad expression")
        self.assertEqual(result.verdict, "inconclusive")

    def test_unexplained_5xx_is_not_confirmed(self):
        result = self._run("Resident Evil", "Internal Server Error", 200, 500)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("without a bounded XPath signature", result.summary)

    def test_registry_and_input_spec_are_wired(self):
        self.assertEqual(checks.CHECK_FUNCS["xpath-injection"],
                         checks.check_xpath_injection)
        names = [field.name for field in checks.INPUT_SPECS["xpath-injection"]]
        self.assertEqual(names, ["url", "param"])


if __name__ == "__main__":
    unittest.main()
