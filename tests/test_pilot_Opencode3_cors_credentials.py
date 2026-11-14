"""Pilot batch 3 unit tests: CORS credentials (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_cors_credentials import (
    check_cors_credentials,
)


class CorsPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((url, kw.get("headers") or {}))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_cors_credentials(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_reflected_origin_with_credentials_confirms(self):
        headers = {
            "access-control-allow-origin": "https://evil.example",
            "access-control-allow-credentials": "true",
        }
        result, calls = self._run(
            lambda method, url, **kw: (200, headers, "body"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(calls[0][1].get("Origin"), "https://evil.example")

    def test_wildcard_origin_is_not_confirmed(self):
        headers = {
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        }
        result, _ = self._run(lambda method, url, **kw: (200, headers, ""))
        self.assertEqual(result.verdict, "not_found")

    def test_missing_credentials_is_not_confirmed(self):
        headers = {"access-control-allow-origin": "https://evil.example"}
        result, _ = self._run(lambda method, url, **kw: (200, headers, ""))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
