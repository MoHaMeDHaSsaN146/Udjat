"""G-28: reconcile closes only scans whose scan thread is really gone.

Measured 2026-10-30: bringing the dashboard up while a scan ran in another
process marked the live row `failed` ten seconds in, because any `running` row
was assumed dead. Liveness is now explicit — owner pid plus a heartbeat. A
fresh heartbeat is never touched; a stale heartbeat means the scan THREAD is
gone even when its process still answers requests (measured 2026-11-01), so
that row is closed.
"""

import os
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from app import db, scan, web
from test_regressions import ProjectCase

DEAD_PID = 2 ** 31 - 3          # beyond any pid_max: never a live process


class ReconcileOwnershipTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.projects = self.root / 'projects'
        self.db_path = self.projects / 'p1' / 'project.db'
        self.db_path.parent.mkdir(parents=True)
        db.init_project_db(self.db_path)

    def _running(self, owner=os.getpid(), heartbeat_age=None, started_age=None,
                 keep_owner=False):
        scan_id = db.create_scan(self.db_path)
        now = datetime.now(timezone.utc)
        conn = db.get_conn(self.db_path)
        try:
            if not keep_owner:
                conn.execute('UPDATE scans SET owner_pid=? WHERE id=?',
                             (owner, scan_id))
            conn.execute('UPDATE scans SET heartbeat_at=? WHERE id=?',
                         (None if heartbeat_age is None else
                          (now - timedelta(seconds=heartbeat_age)).isoformat(),
                          scan_id))
            if started_age is not None:
                conn.execute('UPDATE scans SET started_at=? WHERE id=?',
                             ((now - timedelta(seconds=started_age)).isoformat(),
                              scan_id))
            conn.commit()
        finally:
            conn.close()
        return scan_id

    def _status(self, scan_id):
        return db.get_scan(self.db_path, scan_id)['status']

    def _reconcile(self, **kw):
        with patch.object(web, 'PROJECTS_DIR', self.projects):
            return web.reconcile_interrupted_scans(**kw)

    # -- the regression itself -------------------------------------------
    def test_live_owner_with_a_fresh_heartbeat_is_left(self):
        scan_id = self._running(owner=os.getpid(), heartbeat_age=5)
        self.assertEqual(self._reconcile(), 0)
        self.assertEqual(self._status(scan_id), 'running')

    def test_live_owner_with_a_stale_heartbeat_is_closed(self):
        # The pid answers requests, but the scan thread stopped ticking: the
        # row is the dead thread, not the live server (measured 2026-11-01).
        scan_id = self._running(owner=os.getpid(), heartbeat_age=900)
        self.assertEqual(self._reconcile(), 1)
        self.assertEqual(self._status(scan_id), 'failed')

    def test_dead_owner_with_stale_heartbeat_is_closed(self):
        scan_id = self._running(owner=DEAD_PID, heartbeat_age=900)
        self.assertEqual(self._reconcile(), 1)
        self.assertEqual(self._status(scan_id), 'failed')

    def test_dead_owner_with_fresh_heartbeat_is_left_for_the_next_pass(self):
        scan_id = self._running(owner=DEAD_PID, heartbeat_age=5)
        self.assertEqual(self._reconcile(), 0)
        self.assertEqual(self._status(scan_id), 'running')

    def test_legacy_row_without_owner_uses_its_age(self):
        old = self._running(owner=None, heartbeat_age=None, started_age=3600)
        fresh = self._running(owner=None, heartbeat_age=None, started_age=5)
        self.assertEqual(self._reconcile(), 1)
        self.assertEqual(self._status(old), 'failed')
        self.assertEqual(self._status(fresh), 'running')

    def test_closed_scan_is_not_reopened_or_double_counted(self):
        scan_id = self._running(owner=DEAD_PID, heartbeat_age=900)
        self.assertEqual(self._reconcile(), 1)
        self.assertEqual(self._reconcile(), 0)
        self.assertEqual(self._status(scan_id), 'failed')

    def test_stale_after_is_honoured(self):
        scan_id = self._running(owner=DEAD_PID, heartbeat_age=30)
        self.assertEqual(self._reconcile(stale_after=60), 0)
        self.assertEqual(self._reconcile(stale_after=10), 1)
        self.assertEqual(self._status(scan_id), 'failed')


class OwnershipRecordTests(ProjectCase):
    def test_create_scan_records_this_process_and_a_beat(self):
        scan_id = db.create_scan(self.project.db_path)
        live = db.scan_liveness(self.project.db_path, scan_id)
        self.assertEqual(live['owner_pid'], os.getpid())
        self.assertTrue(live['heartbeat_at'])
        self.assertEqual(live['status'], 'running')

    def test_heartbeat_thread_keeps_ticking(self):
        scan_id = db.create_scan(self.project.db_path)
        first = db.scan_liveness(self.project.db_path, scan_id)['heartbeat_at']
        time.sleep(0.02)
        with patch.object(scan, 'HEARTBEAT_INTERVAL', 0.05):
            stop = scan._start_heartbeat(self.project.db_path, scan_id)
            try:
                deadline = time.time() + 2.0
                while time.time() < deadline:
                    if db.scan_liveness(self.project.db_path,
                                        scan_id)['heartbeat_at'] != first:
                        break
                    time.sleep(0.02)
            finally:
                stop.set()
        self.assertNotEqual(db.scan_liveness(self.project.db_path,
                                             scan_id)['heartbeat_at'], first)

    def test_pre_ownership_database_is_migrated(self):
        # A project DB created before this change has no owner columns.
        conn = db.get_conn(self.project.db_path)
        try:
            conn.execute('DROP TABLE scans')
            conn.execute('CREATE TABLE scans (id INTEGER PRIMARY KEY, '
                         'started_at TEXT NOT NULL, finished_at TEXT, '
                         'status TEXT NOT NULL)')
            conn.execute("INSERT INTO scans(started_at,status) VALUES(?, 'running')",
                         (db.now_iso(),))
            conn.commit()
        finally:
            conn.close()
        db._ALTERED.discard(str(self.project.db_path))
        live = db.scan_liveness(self.project.db_path, 1)
        self.assertIn('owner_pid', live)
        self.assertIn('heartbeat_at', live)
        self.assertIsNone(live['owner_pid'])


if __name__ == '__main__':
    unittest.main()


class LegacySchemaMigrationTests(ProjectCase):
    def test_owner_columns_survive_the_shared_once_per_process_cache(self):
        """A pre-ownership DB must still be migrated after init_project_db.

        Measured 2026-10-31: `ensure_scan_checkpoints_started` ran first during
        project init and wrote the bare database path into the shared
        one-shot cache, so `ensure_scan_owner_columns` returned early forever
        and every scan POST on such a project answered 500.
        """
        path = self.root / 'projects' / 'legacy' / 'project.db'
        path.parent.mkdir(parents=True)
        conn = db.get_conn(path)
        try:
            conn.executescript(
                'CREATE TABLE scans (id INTEGER PRIMARY KEY, started_at TEXT NOT NULL,'
                ' finished_at TEXT, status TEXT NOT NULL);'
                'CREATE TABLE scan_checkpoints (scan_id INTEGER NOT NULL,'
                ' collector_name TEXT NOT NULL);')
            conn.commit()
        finally:
            conn.close()

        db.init_project_db(path)          # marks the path in the shared cache
        scan_id = db.create_scan(path)    # must still find room for ownership

        conn = db.get_conn(path)
        try:
            columns = {row[1] for row in conn.execute('PRAGMA table_info(scans)')}
        finally:
            conn.close()
        self.assertIn('owner_pid', columns)
        self.assertIn('heartbeat_at', columns)
        db.set_scan_owner(path, scan_id, os.getpid())
        self.assertEqual(db.scan_liveness(path, scan_id)['owner_pid'], os.getpid())
