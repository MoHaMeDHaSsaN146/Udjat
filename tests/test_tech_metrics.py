"""Technique-run metrics: tolerant JSONL read, counts, latest per card."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from app import tech_metrics


class MetricsTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "runs.jsonl"

    def test_missing_file_is_empty(self):
        self.assertEqual(tech_metrics.summary(self.path)["runs"], 0)

    def test_counts_skip_bad_lines_and_keep_latest_verdict(self):
        rows = [
            {"pack_id": "idor", "verdict": "candidate", "requests": 4,
             "retest": "not_run", "ground_truth": "vulnerable"},
            {"pack_id": "idor", "verdict": "negative", "requests": 6,
             "retest": "clean", "ground_truth": "vulnerable"},
            {"pack_id": "xss", "verdict": "skipped", "requests": 1},
        ]
        self.path.write_text(
            "\n".join(json.dumps(r) for r in rows) + "\nnot-json\n",
            encoding="utf-8")

        got = tech_metrics.summary(self.path)

        self.assertEqual(got["runs"], 3)
        self.assertEqual(got["skipped"], 1)
        self.assertEqual(got["verdicts"], {"candidate": 1, "negative": 1,
                                           "skipped": 1})
        self.assertEqual(got["retests"], {"clean": 1, "not_run": 2})
        by_id = {row["pack_id"]: row for row in got["packs"]}
        self.assertEqual(by_id["idor"]["runs"], 2)
        self.assertEqual(by_id["idor"]["requests"], 10)
        self.assertEqual(by_id["idor"]["last_verdict"], "negative")
        self.assertEqual(by_id["idor"]["last_retest"], "clean")


if __name__ == "__main__":
    unittest.main()
