"""Pilot batch 3 unit tests: SSTI arithmetic (mocked HTTP only)."""
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_ssti_arithmetic import (
    check_ssti_arithmetic,
)


class SstiPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_ssti_arithmetic(
                {"hostname": "example.test"},
                {"url": "https://example.test/search", "param": "q"}, None)
        return result, calls

    def test_evaluated_product_confirms(self):
        result, calls = self._run(
            lambda method, url, **kw: (200, {}, "<p>udjat739122173</p>"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)
        self.assertIn("7391", urllib.parse.unquote_plus(calls[0]))

    def test_literal_expression_is_not_found(self):
        def fake(method, url, **kw):
            payload = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query)["q"][0]
            return 200, {}, f"<p>{payload}</p>"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_wrong_product_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (200, {}, "<p>udjat739122174</p>"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
