"""Pilot batch 2 unit tests: hidden API endpoint (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_api_unused_endpoint import (
    check_api_unused_endpoint,
)


class UnusedEndpointPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_api_unused_endpoint(
                {"hostname": "example.test"},
                {"url": "https://example.test", "product_id": "1"}, None)
        return result, calls

    def test_patch_advertised_confirms_without_patch(self):
        def fake(method, url, **kw):
            if method == "OPTIONS":
                return 204, {"allow": "GET, PATCH"}, ""
            return 405, {"allow": "GET, PATCH"}, "method not allowed"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual([c[0] for c in calls], ["OPTIONS", "GET"])
        self.assertTrue(calls[0][1].endswith("/api/products/1/price"))

    def test_read_only_endpoint_is_not_found(self):
        def fake(method, url, **kw):
            return 405, {"allow": "GET"}, "method not allowed"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_absent_endpoint_is_not_found(self):
        def fake(method, url, **kw):
            return 404, {}, "not found"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
