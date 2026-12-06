"""Retention pruning: only old run directories, dry-run by default."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from app import prune


class PruneTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name) / "fixture"
        self.runs = self.project / "runs"
        self.old = self.runs / "20260101-000000-000000"
        self.new = self.runs / "20261201-000000-000000"
        for path in (self.old, self.new):
            path.mkdir(parents=True)
            (path / "run.log").write_text("x" * 10, encoding="utf-8")
        ancient = time.time() - 30 * 86_400
        os.utime(self.old, (ancient, ancient))
        (self.project / "project.db").write_bytes(b"not a db on purpose")

    def test_dry_run_reports_without_deleting(self):
        result = prune.prune_project(self.project, 14, dry_run=True)

        self.assertEqual(result["candidates"], 1)
        self.assertEqual(result["removed"], 0)
        self.assertTrue(self.old.exists())
        self.assertTrue(self.new.exists())

    def test_apply_removes_only_old_runs_and_keeps_the_db(self):
        result = prune.prune_project(self.project, 14, dry_run=False)

        self.assertEqual(result["removed"], 1)
        self.assertFalse(self.old.exists())
        self.assertTrue(self.new.exists())
        self.assertTrue((self.project / "project.db").exists())

    def test_minimum_age_is_enforced(self):
        with self.assertRaisesRegex(ValueError, "refusing to prune"):
            prune.prune_project(self.project, prune.MIN_DAYS - 1)


if __name__ == "__main__":
    unittest.main()
