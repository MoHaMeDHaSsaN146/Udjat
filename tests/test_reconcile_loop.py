"""Round 4: interrupted scans must be closed while the server keeps running."""
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import web  # noqa: E402


class ReconcileLoopTests(unittest.TestCase):
    def setUp(self):
        self._orig = web.reconcile_interrupted_scans
        self._started = web._RECONCILE_STARTED
        web._RECONCILE_STARTED = False

    def tearDown(self):
        web.reconcile_interrupted_scans = self._orig
        web._RECONCILE_STARTED = self._started

    def test_loop_calls_reconcile_more_than_once(self):
        calls = []
        web.reconcile_interrupted_scans = lambda stale_after=120.0: calls.append(1) or 0
        stop = threading.Event()
        t = threading.Thread(target=web._reconcile_loop, args=(stop, 0.02), daemon=True)
        t.start()
        time.sleep(0.25)
        stop.set()
        t.join(2)
        self.assertGreaterEqual(len(calls), 2)
        self.assertFalse(t.is_alive())

    def test_loop_survives_a_failing_pass(self):
        seen = []

        def boom(stale_after=120.0):
            seen.append(1)
            raise OSError("share went away")

        web.reconcile_interrupted_scans = boom
        stop = threading.Event()
        t = threading.Thread(target=web._reconcile_loop, args=(stop, 0.02), daemon=True)
        t.start()
        time.sleep(0.25)
        stop.set()
        t.join(2)
        self.assertGreaterEqual(len(seen), 2)

    def test_loop_closes_a_dead_scan_without_a_restart(self):
        """A row owned by a dead pid with an old heartbeat is closed in-process."""
        tmp = Path(self._mkdtemp())
        proj = tmp / "deadscan"
        proj.mkdir()
        db_path = proj / "project.db"
        from app import db as appdb
        appdb.init_project_db(db_path)
        with appdb.get_conn(db_path) as conn:
            old = "2020-01-01T00:00:00+00:00"
            cur = conn.execute(
                "INSERT INTO scans(started_at, status, owner_pid, heartbeat_at) "
                "VALUES(?, 'running', 999999, ?)", (old, old))
            scan_id = int(cur.lastrowid)
        self.assertTrue(scan_id)
        old_dir = web.PROJECTS_DIR
        web.PROJECTS_DIR = tmp
        try:
            stop = threading.Event()
            t = threading.Thread(target=web._reconcile_loop, args=(stop, 0.05), daemon=True)
            t.start()
            deadline = time.time() + 3
            status = "running"
            while time.time() < deadline:
                status = appdb.list_scans(db_path, limit=5)[0]["status"]
                if status != "running":
                    break
                time.sleep(0.05)
            stop.set()
            t.join(2)
            self.assertNotEqual(status, "running")
        finally:
            web.PROJECTS_DIR = old_dir

    def test_ensure_runs_once_per_process(self):
        web.reconcile_interrupted_scans = lambda stale_after=120.0: 0
        self.assertTrue(web.ensure_reconcile_loop(0.05))
        self.assertFalse(web.ensure_reconcile_loop(0.05))

    def _dead_row(self, tmp, owner_pid, heartbeat):
        from app import db as appdb
        proj = tmp / f"proj{owner_pid}{abs(hash(heartbeat)) % 1000}"
        proj.mkdir()
        db_path = proj / "project.db"
        appdb.init_project_db(db_path)
        with appdb.get_conn(db_path) as conn:
            cur = conn.execute(
                "INSERT INTO scans(started_at, status, owner_pid, heartbeat_at) "
                "VALUES(?, 'running', ?, ?)",
                ("2020-01-01T00:00:00+00:00", owner_pid, heartbeat))
            return db_path, int(cur.lastrowid)

    def _wait_status(self, db_path, scan_id, want, seconds=3.0):
        from app import db as appdb
        stop = threading.Event()
        t = threading.Thread(target=web._reconcile_loop, args=(stop, 0.05), daemon=True)
        t.start()
        deadline = time.time() + seconds
        status = "running"
        try:
            while time.time() < deadline:
                status = appdb.list_scans(db_path, limit=5)[0]["status"]
                if status != "running":
                    break
                time.sleep(0.05)
        finally:
            stop.set()
            t.join(2)
        return status

    def test_closes_a_scan_whose_thread_died_inside_a_live_process(self):
        import os
        tmp = Path(self._mkdtemp())
        db_path, _ = self._dead_row(tmp, os.getpid(), "2020-01-01T00:00:00+00:00")
        old_dir = web.PROJECTS_DIR
        web.PROJECTS_DIR = tmp
        try:
            self.assertNotEqual(self._wait_status(db_path, 1, "failed"), "running")
        finally:
            web.PROJECTS_DIR = old_dir

    def test_leaves_a_fresh_scan_in_a_live_process_alone(self):
        import os
        from app.db import now_iso
        tmp = Path(self._mkdtemp())
        db_path, _ = self._dead_row(tmp, os.getpid(), now_iso())
        old_dir = web.PROJECTS_DIR
        web.PROJECTS_DIR = tmp
        try:
            self.assertEqual(self._wait_status(db_path, 1, "failed"), "running")
        finally:
            web.PROJECTS_DIR = old_dir

    @staticmethod
    def _mkdtemp():
        import tempfile
        return tempfile.mkdtemp(prefix="udjat-reconcile-")


if __name__ == "__main__":
    unittest.main()
