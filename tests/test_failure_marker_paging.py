"""Failure marker outside the DB + paged project list.

Measured 2026-11-01: /projects opened all 242 project DBs (1.64s cold), and a
scan whose DB could not be written stayed `running` because the only record of
the failure was a row that never got updated.
"""
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from app import db as appdb
from app import web


class FailureMarkerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = self.tmp / "p" / "project.db"
        self.db_path.parent.mkdir()
        appdb.init_project_db(self.db_path)

    def test_round_trip(self):
        self.assertIsNone(appdb.read_failure_marker(self.db_path, 7))
        path = appdb.write_failure_marker(self.db_path, 7, "scan crashed: boom")
        self.assertEqual(path.name, "scan-7.failed.json")
        self.assertTrue(path.exists())
        marker = appdb.read_failure_marker(self.db_path, 7)
        self.assertEqual(marker["status"], "failed")
        self.assertIn("boom", marker["reason"])
        self.assertEqual(marker["scan_id"], 7)

    def test_corrupt_marker_is_not_a_failure(self):
        path = appdb.failure_marker_path(self.db_path, 9)
        path.write_text("{not json", encoding="utf-8")
        self.assertIsNone(appdb.read_failure_marker(self.db_path, 9))

    def test_running_row_plus_marker_reports_failed(self):
        with appdb.get_conn(self.db_path) as conn:
            cur = conn.execute(
                "INSERT INTO scans(started_at, status) VALUES('2020-01-01T00:00:00+00:00','running')")
            scan_id = cur.lastrowid
        appdb.write_failure_marker(self.db_path, scan_id, "could not write scan row")
        project = web.Project(name="p", root_target="x", project_dir=self.db_path.parent,
                              db_path=self.db_path, scope_path=self.db_path.parent / ".scope")
        snap = web._scan_snapshot(project, scan_id)
        self.assertEqual(snap["scan"]["status"], "failed")
        self.assertIn("could not write", snap["scan"]["interrupted"])


class ProjectPagingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old = web.PROJECTS_DIR
        web.PROJECTS_DIR = self.tmp
        for i in range(12):
            d = self.tmp / f"proj{i:02d}"
            d.mkdir()
            appdb.init_project_db(d / "project.db")

    def tearDown(self):
        web.PROJECTS_DIR = self.old

    def test_page_returns_only_that_slice(self):
        self.assertEqual(len(web.project_summaries()), 12)          # old behaviour
        self.assertEqual(len(web.project_summaries(1, per_page=5)), 5)
        self.assertEqual(len(web.project_summaries(3, per_page=5)), 2)
        self.assertEqual([p["name"] for p in web.project_summaries(1, per_page=5)],
                         [f"proj{i:02d}" for i in range(5)])
        self.assertEqual(web.project_page_count(per_page=5), 3)
        self.assertEqual(web.project_page_count(per_page=50), 1)

    def test_page_is_cheaper_than_the_whole_list(self):
        t = time.time(); web.project_summaries(); full = time.time() - t
        t = time.time(); web.project_summaries(1, per_page=3); page = time.time() - t
        self.assertLess(page, full)      # fewer DBs opened per request


if __name__ == "__main__":
    unittest.main()
