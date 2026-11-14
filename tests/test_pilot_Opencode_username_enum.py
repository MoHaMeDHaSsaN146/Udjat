"""Pilot unit tests: username enumeration (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_username_enum import check_username_enumeration


class UsernameEnumerationPilotTests(unittest.TestCase):
    def _run(self, responses):
        calls = []

        def fake(method, url, **kw):
            calls.append((method, kw))
            return responses[len(calls) - 1]

        with patch.object(checks, "_http", side_effect=fake):
            result = check_username_enumeration(
                {"hostname": "example.test"},
                {"url": "https://example.test/login", "username": "wiener",
                 "invalid_username": "udjat-invalid-user",
                 "password": "Udjat-NotARealPassword-1"}, None)
        return result, calls

    def test_different_error_markers_confirm(self):
        result, calls = self._run([
            (200, {}, "Incorrect password"),
            (200, {}, "Invalid username"),
        ])
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertNotIn("Udjat-NotARealPassword-1", result.evidence)

    def test_identical_errors_are_not_found(self):
        result, _ = self._run([
            (200, {}, "Invalid username"),
            (200, {}, "Invalid username"),
        ])
        self.assertEqual(result.verdict, "not_found")

    def test_length_only_difference_is_not_found(self):
        def fake(method, url, **kw):
            body = kw.get("body") or b""
            return 200, {}, ("x" * 120 if b"wiener" in body else "x" * 40)

        with patch.object(checks, "_http", side_effect=fake):
            result = check_username_enumeration(
                {"hostname": "example.test"},
                {"url": "https://example.test/login", "username": "wiener",
                 "invalid_username": "udjat-invalid-user",
                 "password": "Udjat-NotARealPassword-1"}, None)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
