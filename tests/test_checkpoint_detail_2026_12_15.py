"""C5: partial/failed collector reasons survive the scan in scan_checkpoints.detail."""

from __future__ import annotations

import sqlite3
from unittest.mock import patch

from app import db, runtime, scan
from test_regressions import ProjectCase


class CheckpointDetailDbTests(ProjectCase):
    def test_result_detail_round_trip_and_done_clears_it(self):
        sid = db.create_scan(self.project.db_path)
        db.mark_checkpoint_started(self.project.db_path, sid, "crawler")
        db.mark_checkpoint_result(self.project.db_path, sid, "crawler",
                                  "partial", "katana: timed out — ")
        rows = db.scan_coverage(self.project.db_path, sid)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "partial")
        self.assertEqual(rows[0]["detail"], "katana: timed out —")

        db.mark_checkpoint_done(self.project.db_path, sid, "crawler")
        rows = db.scan_coverage(self.project.db_path, sid)
        self.assertEqual(rows[0]["status"], "done")
        self.assertEqual(rows[0]["detail"], "")

    def test_done_status_never_keeps_a_stale_detail(self):
        sid = db.create_scan(self.project.db_path)
        db.mark_checkpoint_started(self.project.db_path, sid, "crawler")
        db.mark_checkpoint_result(self.project.db_path, sid, "crawler",
                                  "partial", "old reason")
        db.mark_checkpoint_result(self.project.db_path, sid, "crawler", "done")
        self.assertEqual(db.scan_coverage(self.project.db_path, sid)[0]["detail"], "")

    def test_old_table_gets_the_detail_column(self):
        path = self.root / "old.db"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE scan_checkpoints (scan_id INTEGER, "
                     "collector_name TEXT, status TEXT, finished_at TEXT)")
        conn.commit()
        conn.close()
        db.ensure_scan_checkpoints_started(path)
        conn = db.get_conn(path)
        try:
            cols = {row[1] for row in conn.execute(
                "PRAGMA table_info(scan_checkpoints)").fetchall()}
        finally:
            conn.close()
        self.assertIn("detail", cols)
        self.assertIn("started_at", cols)


class ScanWritesDetailTests(ProjectCase):
    def test_partial_and_failed_collectors_keep_their_reason(self):
        from app import playbook_engine
        from app.watchlist import store

        def partial(*args):
            runtime.mark_outcome("partial", "crawler: timed out — proxy refused")
            return []

        def broken(*args):
            raise RuntimeError("boom")

        with patch.dict(scan.COLLECTORS,
                        {"fixture_partial": partial, "fixture_broken": broken},
                        clear=True), \
                patch.dict(scan.COLLECTOR_DEPS,
                           {"fixture_partial": set(), "fixture_broken": set()},
                           clear=True), \
                patch.object(playbook_engine, "match_and_record", return_value=[]), \
                patch.object(store, "upsert_project_tech", return_value=0):
            sid = scan.run_scan(self.project, ["fixture_partial", "fixture_broken"],
                                include_subdomains=False)
        coverage = {row["collector_name"]: row
                    for row in db.scan_coverage(self.project.db_path, sid)}
        self.assertEqual(coverage["fixture_partial"]["status"], "partial")
        self.assertIn("timed out", coverage["fixture_partial"]["detail"])
        self.assertEqual(coverage["fixture_broken"]["status"], "failed")
        self.assertIn("boom", coverage["fixture_broken"]["detail"])

    def test_snapshot_exposes_coverage_for_the_live_page(self):
        from app import web
        sid = db.create_scan(self.project.db_path, target="example.test")
        db.mark_checkpoint_started(self.project.db_path, sid, "crawler")
        db.mark_checkpoint_result(self.project.db_path, sid, "crawler",
                                  "partial", "nuclei: timed out")
        snap = web._scan_snapshot(self.project, sid)
        self.assertEqual(snap["coverage"][0]["collector_name"], "crawler")
        self.assertEqual(snap["coverage"][0]["detail"], "nuclei: timed out")
