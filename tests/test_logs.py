"""Focused checks for the dashboard's redacted terminal log surface."""

import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import logs


class LogCaptureTests(unittest.TestCase):
    def setUp(self):
        logs.clear()

    def test_redaction_masks_headers_and_pairs(self):
        text = logs.redact(
            "Authorization: Bearer abc.def\n"
            "Cookie: sid=canary-cookie\n"
            "password=hunter2 token=canary-token\n"
            "GET /x?api_key=canary-key HTTP/1.1"
        )
        for secret in ("abc.def", "canary-cookie", "hunter2", "canary-token",
                       "canary-key"):
            self.assertNotIn(secret, text)
        self.assertIn("[REDACTED]", text)

    def test_formatter_uses_utc(self):
        record = logging.LogRecord(
            "app.test", logging.INFO, __file__, 1, "utc", None, None
        )
        record.created = 0
        line = logs._formatter().format(record)
        self.assertTrue(line.startswith("1970-01-01T00:00:00Z "), line)

    def test_recent_filters_and_bounds(self):
        logs._buffer.extend([
            "2026-01-01T00:00:00Z INFO app.scan: collector started",
            "2026-01-01T00:00:01Z WARNING app.scan: tool failed",
            "2026-01-01T00:00:02Z ERROR app.scan: collector stopped",
        ])
        result = logs.recent(limit=2, level="WARNING")
        self.assertEqual(result["count"], 1)
        self.assertIn("tool failed", result["lines"][0])
        result = logs.recent(limit=99, query="collector")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["limit"], 99)

    def test_recent_clamps_bad_limit(self):
        result = logs.recent(limit=0)
        self.assertEqual(result["limit"], 1)

    def test_terminal_tail_redacts_and_filters(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "terminal.log"
            path.write_text(
                "INFO: Authorization: Bearer canary-terminal\n"
                "\x1b[31mERROR: token=canary-error\x1b[0m\n"
                "INFO: ordinary\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"UDJAT_TERMINAL_LOG": str(path)}):
                result = logs.recent(limit=5, level="ERROR", source="terminal")
        self.assertEqual(result["source"], "terminal")
        self.assertTrue(result["available"])
        self.assertEqual(result["count"], 1)
        self.assertTrue(result["lines"][0].startswith("ERROR:"))
        self.assertNotIn("canary-error", result["lines"][0])
        self.assertNotIn("\x1b", result["lines"][0])

    def test_terminal_missing_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing-terminal.log"
            with mock.patch.dict(os.environ, {"UDJAT_TERMINAL_LOG": str(path)}):
                result = logs.recent(source="terminal")
        self.assertEqual(result["source"], "terminal")
        self.assertFalse(result["available"])
        self.assertEqual(result["lines"], [])


if __name__ == "__main__":
    unittest.main()
