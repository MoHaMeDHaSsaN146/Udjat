"""The interrupted-scan log line must say which kind of death it saw.

Measured 2026-11-01: a scan thread died inside a running server, reconcile
closed the row correctly, and the log said "owner pid N is gone" while that pid
was answering /docs. Anyone reading the log chases a dead process that is alive.
"""
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from app import db as appdb
from app import web


class ReconcileLogMessageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old = web.PROJECTS_DIR
        web.PROJECTS_DIR = self.tmp
        proj = self.tmp / "deadproj"
        proj.mkdir()
        self.db_path = proj / "project.db"
        appdb.init_project_db(self.db_path)

    def tearDown(self):
        web.PROJECTS_DIR = self.old

    def _row(self, owner_pid, heartbeat):
        with appdb.get_conn(self.db_path) as conn:
            conn.execute(
                "INSERT INTO scans(started_at, status, owner_pid, heartbeat_at) "
                "VALUES(?, 'running', ?, ?)",
                ("2020-01-01T00:00:00+00:00", owner_pid, heartbeat))

    def _run_once(self):
        stop = threading.Event()
        t = threading.Thread(target=web._reconcile_loop, args=(stop, 0.05), daemon=True)
        start = time.time()
        with self.assertLogs("app.web", level="WARNING") as logs:
            t.start()
            while time.time() - start < 3 and not any(
                    "marked failed" in line for line in logs.output):
                time.sleep(0.05)
        stop.set()
        t.join(2)
        return "\n".join(logs.output)

    def test_live_pid_says_thread_stopped_not_pid_gone(self):
        self._row(os.getpid(), "2020-01-01T00:00:00+00:00")
        text = self._run_once()
        self.assertIn("is alive but the scan thread stopped heartbeating", text)
        self.assertNotIn("is gone", text)

    def test_dead_pid_still_says_gone(self):
        self._row(999998, "2020-01-01T00:00:00+00:00")
        text = self._run_once()
        self.assertIn("is gone; last heartbeat", text)


if __name__ == "__main__":
    unittest.main()
