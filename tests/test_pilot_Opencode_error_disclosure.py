"""Pilot unit tests: verbose error disclosure (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_error_disclosure import (
    check_verbose_error_disclosure,
)


class ErrorDisclosurePilotTests(unittest.TestCase):
    def _run(self, responses):
        calls = []

        def fake(method, url, **kw):
            calls.append(url)
            return responses[len(calls) - 1]

        with patch.object(checks, "_http", side_effect=fake):
            result = check_verbose_error_disclosure(
                {"hostname": "example.test"},
                {"url": "https://example.test/product",
                 "param": "productId"}, None)
        return result, calls

    def test_version_banner_confirms_and_keeps_marker_only(self):
        result, calls = self._run([
            (200, {}, "<html>product page</html>"),
            (500, {}, "<html>java.lang.RuntimeException Apache Struts 2 2.3.31</html>"),
        ])
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertIn("Apache Struts 2 2.3.31", result.evidence)
        self.assertNotIn("<html>", result.evidence)

    def test_generic_errors_are_not_found(self):
        result, _ = self._run([
            (200, {}, "<html>product page</html>"),
            (200, {}, "<html>product page</html>"),
        ])
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
