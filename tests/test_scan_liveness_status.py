"""The status API must distinguish a working scan from a dead-beat one."""
import logging
import tempfile
import time
import unittest
from pathlib import Path

from app import db, scan, web


class LivenessSummaryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "project.db"
        db.init_project_db(self.path)
        self.scan_id = db.create_scan(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fresh_beat_is_not_stalled(self):
        row = web._scan_liveness(self.path, self.scan_id, {"status": "running"})
        self.assertFalse(row["stalled"])
        self.assertIsNotNone(row["heartbeat_at"])
        self.assertLess(row["heartbeat_age_s"], 10)
        self.assertIsNotNone(row["owner_pid"])

    def test_old_beat_is_stalled_while_running(self):
        conn = db.get_conn(self.path)
        try:
            conn.execute("UPDATE scans SET heartbeat_at='2020-01-01T00:00:00+00:00' WHERE id=?",
                         (self.scan_id,))
            conn.commit()
        finally:
            conn.close()
        row = web._scan_liveness(self.path, self.scan_id, {"status": "running"})
        self.assertTrue(row["stalled"])
        self.assertGreater(row["heartbeat_age_s"], 3600)

    def test_finished_scan_is_never_stalled(self):
        conn = db.get_conn(self.path)
        try:
            conn.execute("UPDATE scans SET heartbeat_at='2020-01-01T00:00:00+00:00' WHERE id=?",
                         (self.scan_id,))
            conn.commit()
        finally:
            conn.close()
        db.finish_scan(self.path, self.scan_id, "done")
        row = web._scan_liveness(self.path, self.scan_id,
                                 {"status": "done"})
        self.assertFalse(row["stalled"])


class HeartbeatLoggingTest(unittest.TestCase):
    def test_failure_warns_once_per_streak(self):
        seen = []

        class Collect(logging.Handler):
            def emit(self, record):
                seen.append(record)

        logger = logging.getLogger("app.scan")
        handler = Collect(level=logging.DEBUG)
        logger.addHandler(handler)
        previous = scan.HEARTBEAT_INTERVAL
        scan.HEARTBEAT_INTERVAL = 0.01
        try:
            stop = scan._start_heartbeat(Path(tempfile.gettempdir()) / "no-such-dir-udjat" / "p.db", 7)
            time.sleep(0.08)
            stop.set()
        finally:
            scan.HEARTBEAT_INTERVAL = previous
            logger.removeHandler(handler)

        warnings = [r for r in seen if r.levelno == logging.WARNING]
        self.assertEqual(len(warnings), 1, [r.getMessage() for r in seen])
        self.assertIn("heartbeat failed", warnings[0].getMessage())


if __name__ == "__main__":
    unittest.main()
