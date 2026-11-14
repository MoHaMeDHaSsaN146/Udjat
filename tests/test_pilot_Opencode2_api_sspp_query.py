"""Pilot batch 2 unit tests: query-string SSPP (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_api_sspp_query import (
    check_api_sspp_query,
)


class SsppQueryPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url, kw.get("body") or b""))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_api_sspp_query(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_distinct_internal_error_confirms(self):
        def fake(method, url, **kw):
            body = kw.get("body") or b""
            if b"field" in body:
                return 200, {}, "Invalid field"
            return 200, {}, "Invalid username"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertIn(b"field%3Dx", calls[1][2])
        self.assertNotIn("token", result.evidence.lower())

    def test_same_error_is_not_found(self):
        def fake(method, url, **kw):
            return 200, {}, "Invalid username"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_server_error_is_not_confirmed(self):
        def fake(method, url, **kw):
            return 500, {}, "Invalid field"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
