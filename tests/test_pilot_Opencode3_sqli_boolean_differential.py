"""Pilot batch 3 unit tests: boolean SQLi differential (mocked HTTP only)."""
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_sqli_boolean_differential import (
    check_sqli_boolean_differential,
)


class SqliBooleanPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_sqli_boolean_differential(
                {"hostname": "example.test"},
                {"url": "https://example.test/filter", "param": "category"},
                None)
        return result, calls

    def test_true_matches_and_false_differs(self):
        def fake(method, url, **kw):
            decoded = urllib.parse.unquote_plus(url)
            if "1'='2" in decoded:
                return 200, {}, "x" * 400
            return 200, {}, "x" * 1000

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 3)
        self.assertIn("1%27%3D%272", calls[-1])

    def test_equal_lengths_are_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (200, {}, "x" * 1000))
        self.assertEqual(result.verdict, "not_found")

    def test_error_response_is_not_found(self):
        def fake(method, url, **kw):
            if "1'='2" in urllib.parse.unquote_plus(url):
                return 500, {}, "error"
            return 200, {}, "x" * 1000

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
