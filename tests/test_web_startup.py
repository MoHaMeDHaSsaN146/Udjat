"""Startup housekeeping the Kali box needed on 2026-10-26.

Two defects surfaced while restarting the dashboard to load new matcher code:

* `GET /projects` returned 500 because one project on that box predates the
  `service_id` column; `project_summaries` caught OSError/ValueError but not
  `sqlite3.Error`, so a single stale directory took the whole page down.
* `POST /system/restart` was refused by six scans still marked `running`. They
  belonged to a previous interpreter — no thread, no events, no progress — and
  nothing ever reconciled them, so the restart needed the force flag.

Both are pinned here. The reconcile rule is deliberately narrow: this is a
single-process dashboard, so every `running` row at startup is a leftover.
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import db, web  # noqa: E402


class ProjectSummaryRobustnessTest(unittest.TestCase):
    def test_one_unreadable_project_does_not_500_the_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "good-project"
            good.mkdir()
            db.init_project_db(good / "project.db")
            db.create_scan(good / "project.db")
            broken = root / "stale-project"
            broken.mkdir()
            (broken / "project.db").write_bytes(b"this is not a database")
            with patch.object(web, "PROJECTS_DIR", root):
                rows = web.project_summaries()
        self.assertEqual([row["name"] for row in rows], ["good-project"])


class InterruptedScanReconcileTest(unittest.TestCase):
    def test_running_rows_are_closed_at_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "real-target"
            project.mkdir()
            db_path = project / "project.db"
            db.init_project_db(db_path)
            first = db.create_scan(db_path)
            second = db.create_scan(db_path)
            with patch.object(web, "PROJECTS_DIR", root):
                closed = web.reconcile_interrupted_scans()
            statuses = {row["id"]: row["status"] for row in db.list_scans(db_path)}
        self.assertEqual(closed, 2)
        self.assertEqual(statuses, {first: "failed", second: "failed"})

    def test_finished_scans_are_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "done-target"
            project.mkdir()
            db_path = project / "project.db"
            db.init_project_db(db_path)
            scan_id = db.create_scan(db_path)
            db.finish_scan(db_path, scan_id, "partial")
            with patch.object(web, "PROJECTS_DIR", root):
                closed = web.reconcile_interrupted_scans()
            status = db.list_scans(db_path)[0]["status"]
        self.assertEqual(closed, 0)
        self.assertEqual(status, "partial")


if __name__ == "__main__":
    unittest.main()
