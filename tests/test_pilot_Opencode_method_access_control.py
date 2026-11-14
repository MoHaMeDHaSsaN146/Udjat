"""Pilot unit tests: method-based access control bypass (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_method_access_control import (
    check_method_based_access_control,
)


class MethodAccessControlPilotTests(unittest.TestCase):
    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return check_method_based_access_control(
                {"hostname": "example.test"},
                {"url": "https://example.test/admin-roles"}, None)

    def test_nonstandard_method_reaches_handler_confirms(self):
        def fake(method, url, **kw):
            if method == "POSTX":
                return 400, {}, "missing parameter"
            return 403, {}, "Unauthorized"

        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("method-based access control bypass", result.summary)

    def test_both_methods_denied_is_not_found(self):
        result = self._run(lambda method, url, **kw: (403, {}, "Unauthorized"))
        self.assertEqual(result.verdict, "not_found")

    def test_alternate_404_is_not_found(self):
        def fake(method, url, **kw):
            if method == "POSTX":
                return 404, {}, "not found"
            return 403, {}, "Unauthorized"

        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
