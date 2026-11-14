"""Pilot batch 2 unit tests: checkout mass assignment (mocked HTTP only)."""
import json
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_api_mass_assignment import (
    check_api_mass_assignment,
)


class MassAssignmentPilotTests(unittest.TestCase):
    def _run(self, fake, cookie="session=pilot"):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url, kw.get("body") or b""))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_api_mass_assignment(
                {"hostname": "example.test"},
                {"url": "https://example.test", "cookie": cookie}, None)
        return result, calls

    def test_hidden_discount_binding_confirms(self):
        def fake(method, url, **kw):
            if method == "GET":
                return 200, {"content-type": "application/json"}, (
                    '{"chosen_discount": 0, "chosen_products": []}')
            payload = json.loads((kw.get("body") or b"{}").decode())
            if "chosen_discount" in payload:
                return 400, {"content-type": "application/json"}, (
                    '{"error": "Invalid discount"}')
            return 400, {"content-type": "application/json"}, (
                '{"error": "Cart is empty"}')

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual([c[0] for c in calls], ["GET", "POST", "POST"])
        self.assertIn(b'"chosen_discount": "x"', calls[-1][2])
        self.assertNotIn("session=pilot", result.evidence)

    def test_generic_rejection_is_not_found(self):
        def fake(method, url, **kw):
            if method == "GET":
                return 200, {}, '{"chosen_discount": 0}'
            return 400, {}, '{"error": "Bad request"}'

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_missing_cookie_is_error(self):
        result = check_api_mass_assignment(
            {"hostname": "example.test"},
            {"url": "https://example.test"}, None)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
