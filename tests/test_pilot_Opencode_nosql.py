"""Pilot unit tests: NoSQL injection detection (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_nosql import check_nosql_injection


class NoSQLPilotTests(unittest.TestCase):
    def _run(self, responses):
        calls = []

        def fake(method, url, **kw):
            calls.append(url)
            return responses[len(calls) - 1]

        with patch.object(checks, "_http", side_effect=fake):
            result = check_nosql_injection(
                {"hostname": "example.test"},
                {"url": "https://example.test/filter?category=Gifts",
                 "param": "category", "baseline": "Gifts"}, None)
        return result, calls

    def test_single_quote_error_confirms(self):
        result, calls = self._run([
            (200, {}, "products list"),
            (500, {}, "SyntaxError: unexpected token in query"),
            (200, {}, ""),
            (200, {}, "products list"),
        ])
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 4)
        self.assertIn("syntax-error", result.summary)
        self.assertNotIn("products list", result.evidence)

    def test_no_error_no_length_difference_is_not_found(self):
        result, calls = self._run([
            (200, {}, "products list"),
            (200, {}, "products list"),
            (200, {}, "products list"),
            (200, {}, "products list"),
        ])
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 4)


if __name__ == "__main__":
    unittest.main()
