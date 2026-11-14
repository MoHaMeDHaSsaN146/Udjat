"""Pilot unit tests: CRLF response-header injection (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_crlf_header_injection import (
    check_crlf_header_injection,
)


class CrlfHeaderInjectionPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_crlf_header_injection(
                {"hostname": "example.test"},
                {"url": "https://example.test/?search=test", "param": "search",
                 "marker": "pilot-marker"}, None)
        return result, calls

    def test_injected_header_confirms(self):
        result, calls = self._run(
            lambda method, url, **kw: (200, {"x-udjat-probe": "pilot-marker"}, "body"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)
        self.assertIn("X-Udjat-Probe", calls[0])
        self.assertNotIn("body", result.evidence)

    def test_missing_injected_header_is_not_found(self):
        result, _ = self._run(lambda method, url, **kw: (200, {}, "body"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
