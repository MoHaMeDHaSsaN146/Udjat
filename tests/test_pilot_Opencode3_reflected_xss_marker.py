"""Pilot batch 3 unit tests: reflected HTML marker (mocked HTTP only)."""
import html
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_reflected_xss_marker import (
    check_reflected_xss_marker,
)


class ReflectedXssPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_reflected_xss_marker(
                {"hostname": "example.test"},
                {"url": "https://example.test/search", "param": "q"}, None)
        return result, calls

    def test_raw_marker_confirms(self):
        def fake(method, url, **kw):
            payload = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query)["q"][0]
            return 200, {}, f"<div>{payload}</div>"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)
        self.assertIn("udjat-", result.evidence)

    def test_encoded_marker_is_not_found(self):
        def fake(method, url, **kw):
            payload = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query)["q"][0]
            return 200, {}, f"<div>{html.escape(payload)}</div>"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_absent_marker_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (200, {}, "<div>no reflection</div>"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
