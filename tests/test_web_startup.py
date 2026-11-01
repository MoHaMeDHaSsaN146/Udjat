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
import time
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
    """The reconcile rule since G-28: a `running` row is closed only when its
    owner pid is gone AND its heartbeat is older than the stale window.

    The first version of this test asserted that every `running` row is a
    leftover, which was true before G-28 and is exactly the behaviour that
    marked a LIVE scan `failed` after a restart. The rows below are aged and
    orphaned explicitly, so the test states the rule instead of a timing
    accident.
    """

    def _age(self, db_path: Path, scan_id: int, *, pid: int,
             seconds_ago: float) -> None:
        # heartbeat_at is an ISO string (db.now_iso), not an epoch number:
        # writing a float makes it unparseable, and _seconds_since then reports
        # "unknown age", which the rule treats as stale.
        from datetime import datetime, timedelta, timezone
        stamp = (datetime.now(timezone.utc)
                 - timedelta(seconds=seconds_ago)).isoformat()
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                "UPDATE scans SET owner_pid=?, heartbeat_at=? WHERE id=?",
                (pid, stamp, scan_id))
            conn.commit()
        finally:
            conn.close()

    def test_a_dead_owner_with_an_old_heartbeat_is_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "real-target"
            project.mkdir()
            db_path = project / "project.db"
            db.init_project_db(db_path)
            first = db.create_scan(db_path)
            second = db.create_scan(db_path)
            # A pid that cannot be running: max_pid + 1 is never live.
            for scan_id in (first, second):
                self._age(db_path, scan_id, pid=2 ** 31 - 1, seconds_ago=600)
            with patch.object(web, "PROJECTS_DIR", root):
                closed = web.reconcile_interrupted_scans()
            statuses = {row["id"]: row["status"] for row in db.list_scans(db_path)}
        self.assertEqual(closed, 2)
        self.assertEqual(statuses, {first: "failed", second: "failed"})

    def test_a_live_owner_with_a_fresh_heartbeat_is_never_closed(self):
        # G-28, revised 2026-11-01: a scan running in another process looks
        # identical to a dead one from the database alone. Its pid alone is NOT
        # proof — a live pid whose scan thread died kept a row `running` for
        # 80s+ (see tests/test_reconcile_loop.py). Live pid + fresh heartbeat
        # is the pair that proves life; the old `stale_after=0` variant closed
        # a perfectly healthy scan on the first pass.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "live-target"
            project.mkdir()
            db_path = project / "project.db"
            db.init_project_db(db_path)
            scan_id = db.create_scan(db_path)          # owner_pid = this process
            with patch.object(web, "PROJECTS_DIR", root):
                closed = web.reconcile_interrupted_scans(stale_after=60)
            status = db.list_scans(db_path)[0]["status"]
        self.assertEqual(closed, 0)
        self.assertEqual(status, "running")

    def test_a_dead_owner_that_ticked_just_now_is_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "fresh-target"
            project.mkdir()
            db_path = project / "project.db"
            db.init_project_db(db_path)
            scan_id = db.create_scan(db_path)
            self._age(db_path, scan_id, pid=2 ** 31 - 1, seconds_ago=1)
            with patch.object(web, "PROJECTS_DIR", root):
                closed = web.reconcile_interrupted_scans()
            status = db.list_scans(db_path)[0]["status"]
        self.assertEqual(closed, 0)
        self.assertEqual(status, "running")

    def test_finished_scans_are_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "done-target"
            project.mkdir()
            db_path = project / "project.db"
            db.init_project_db(db_path)
            scan_id = db.create_scan(db_path)
            db.finish_scan(db_path, scan_id, "partial")
            self._age(db_path, scan_id, pid=2 ** 31 - 1, seconds_ago=600)
            with patch.object(web, "PROJECTS_DIR", root):
                closed = web.reconcile_interrupted_scans()
            status = db.list_scans(db_path)[0]["status"]
        self.assertEqual(closed, 0)
        self.assertEqual(status, "partial")


if __name__ == "__main__":
    unittest.main()
