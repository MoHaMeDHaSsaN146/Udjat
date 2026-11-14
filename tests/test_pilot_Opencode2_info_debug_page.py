"""Pilot batch 2 unit tests: debug page disclosure (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_info_debug_page import (
    check_info_debug_page,
)


class DebugPagePilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_info_debug_page(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_phpinfo_with_secret_marker_confirms(self):
        def fake(method, url, **kw):
            if url.endswith("/"):
                return 200, {}, "<!-- <a href='/cgi-bin/phpinfo.php'>Debug</a> -->"
            return 200, {"content-type": "text/html"}, (
                "phpinfo() PHP Version 8.2 SECRET_KEY=do-not-store")

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertIn("/cgi-bin/phpinfo.php", calls[-1])
        self.assertNotIn("do-not-store", result.evidence)
        self.assertNotIn("do-not-store", result.response_excerpt)

    def test_missing_secret_marker_is_not_found(self):
        def fake(method, url, **kw):
            if url.endswith("/"):
                return 200, {}, "<!-- <a href='/cgi-bin/phpinfo.php'>Debug</a> -->"
            return 200, {"content-type": "text/html"}, "phpinfo() PHP Version 8.2"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_comment_link_absent_uses_default_debug_path(self):
        def fake(method, url, **kw):
            if url.endswith("/"):
                return 200, {}, "<html>no comment</html>"
            return 404, {}, "not found"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertTrue(calls[-1].endswith("/cgi-bin/phpinfo.php"))


if __name__ == "__main__":
    unittest.main()
