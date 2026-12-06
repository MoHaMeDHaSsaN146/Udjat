"""github_recon leak engines: trufflehog parser and clean skip behaviour."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.collectors import github_recon as gr


class TrufflehogParserTests(unittest.TestCase):
    def test_ndjson_hit_keeps_raw_secret_for_redaction(self) -> None:
        line = json.dumps({
            "DetectorName": "AWS",
            "Verified": False,
            "Raw": "AKIAIOSFODNN7EXAMPLE",
            "SourceMetadata": {"Data": {"Filesystem": {
                "file": "deploy/config.env"}}},
        })
        hits = gr.parse_trufflehog_report(line + "\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["rule"], "AWS")
        self.assertEqual(hits[0]["file"], "deploy/config.env")
        self.assertEqual(hits[0]["secret"], "AKIAIOSFODNN7EXAMPLE")
        self.assertFalse(hits[0]["verified"])
        self.assertNotEqual(hits[0]["match_preview"], hits[0]["secret"])

    def test_verified_flag_and_git_metadata_are_read(self) -> None:
        hit = {
            "DetectorName": "GitHub",
            "Verified": True,
            "Raw": "ghp_supersecrettokenvalue",
            "SourceMetadata": {"Data": {"Git": {
                "file": "src/app.py", "commit": "abc123"}}},
        }
        parsed = gr.parse_trufflehog_report([hit])
        self.assertEqual(parsed[0]["file"], "src/app.py")
        self.assertTrue(parsed[0]["verified"])

    def test_malformed_and_empty_lines_are_skipped(self) -> None:
        parsed = gr.parse_trufflehog_report(
            "not-json\n{}\n" + json.dumps({"DetectorName": "X"}) + "\n")
        self.assertEqual(parsed, [])

    def test_missing_binary_is_a_clean_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
                patch("app.collectors._shell.which", return_value=None):
            self.assertEqual(
                gr._trufflehog_scan(Path(tmp), "owner/repo"), [])


if __name__ == "__main__":
    unittest.main()
