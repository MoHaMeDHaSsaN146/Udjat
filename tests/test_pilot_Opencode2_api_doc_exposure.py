"""Pilot batch 2 unit tests: API documentation exposure (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_api_doc_exposure import (
    check_api_doc_exposure,
)


class ApiDocExposurePilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_api_doc_exposure(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_swagger_json_confirms(self):
        body = '{"swagger": "2.0", "paths": {"/api/users": {}}, "users": []}'
        result, calls = self._run(
            lambda method, url, **kw: (200, {"content-type": "application/json"},
                                       body))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].endswith("/api"))

    def test_plain_html_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (200, {"content-type": "text/html"},
                                       "<html>store front</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_missing_docs_is_not_found(self):
        result, _ = self._run(lambda method, url, **kw: (404, {}, "not found"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
