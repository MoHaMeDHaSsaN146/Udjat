"""Pilot batch 3 unit tests: GraphQL introspection (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_graphql_introspection import (
    check_graphql_introspection,
)


class GraphqlPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url, kw.get("body") or b""))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_graphql_introspection(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_introspection_data_confirms(self):
        result, calls = self._run(
            lambda method, url, **kw: (
                200, {}, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(calls[0][0], "POST")
        self.assertIn(b"__schema", calls[0][2])

    def test_errors_response_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (
                200, {}, '{"errors":[{"message":"introspection disabled"}]}'))
        self.assertEqual(result.verdict, "not_found")

    def test_missing_endpoint_is_not_found(self):
        result, _ = self._run(lambda method, url, **kw: (404, {}, "not found"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
