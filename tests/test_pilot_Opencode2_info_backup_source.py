"""Pilot batch 2 unit tests: backup source disclosure (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_info_backup_source import (
    check_info_backup_source,
)


class BackupSourcePilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_info_backup_source(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_java_backup_confirms_without_secret(self):
        def fake(method, url, **kw):
            if url.endswith("/robots.txt"):
                return 200, {}, "User-agent: *\nDisallow: /backup\n"
            if url.endswith("/backup/"):
                return 200, {}, "index"
            return 200, {"content-type": "text/plain"}, (
                "package com.example; import java.sql.*; "
                "class ProductTemplate { String password = \"s3cr3t\"; }")

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 3)
        self.assertTrue(calls[-1].endswith("ProductTemplate.java.bak"))
        self.assertNotIn("s3cr3t", result.evidence)
        self.assertNotIn("s3cr3t", result.response_excerpt)

    def test_missing_source_file_is_not_found(self):
        def fake(method, url, **kw):
            if url.endswith("/robots.txt"):
                return 200, {}, "Disallow: /backup\n"
            if url.endswith("/backup/"):
                return 200, {}, "index"
            return 404, {}, "not found"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_bad_url_is_error(self):
        result = check_info_backup_source(
            {"hostname": "example.test"}, {"url": "example.test"}, None)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
