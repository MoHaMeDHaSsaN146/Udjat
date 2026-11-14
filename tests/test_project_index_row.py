"""The projects index must cost one connection per project, not five.

Measured 2026-11-01 on the Kali box: /projects returned 200 after 27.6s at 237
projects, while a single-project API call answered in 1.19s. Each row opened
five connections across the VMware share, and every connection re-asserted
`journal_mode=WAL`, which takes a write lock on the file.
"""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app import db, web


class ProjectIndexRowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.dir = Path(self.tmp.name) / 'p1'
        self.db_path = self.dir / 'project.db'
        db.init_project_db(self.db_path)
        db.set_meta(self.db_path, 'root_target', 'demo.testfire.net')

    def tearDown(self):
        self.tmp.cleanup()

    def test_an_empty_project_reports_zeros_and_no_scan(self):
        row = db.project_index_row(self.db_path)
        self.assertEqual(row['target'], 'demo.testfire.net')
        self.assertEqual((row['scans'], row['findings'], row['suggested']), (0, 0, 0))
        self.assertIsNone(row['last_scan'])
        self.assertIsNone(row['last_status'])

    def test_the_newest_scan_is_the_one_shown(self):
        first = db.create_scan(self.db_path)
        second = db.create_scan(self.db_path)
        row = db.project_index_row(self.db_path)
        self.assertGreater(second, first)
        self.assertEqual(row['scans'], 2)
        self.assertEqual(row['last_status'], 'running')
        self.assertTrue(row['last_scan'])


class WalOncePerFileTests(unittest.TestCase):
    """A file keeps its journal mode; re-asserting it per connection is a write."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'a.db'

    def tearDown(self):
        db._WAL_ENSURED.discard(str(self.path))
        self.tmp.cleanup()

    def test_the_pragma_is_asserted_once_per_file(self):
        with patch.object(db, '_enable_wal', return_value=True) as ensured:
            db.get_conn(self.path).close()
            db.get_conn(self.path).close()
        self.assertEqual(ensured.call_count, 1)

    def test_a_failure_is_retried_by_the_next_connection(self):
        with patch.object(db, '_enable_wal', return_value=False) as ensured:
            db.get_conn(self.path).close()
            db.get_conn(self.path).close()
        self.assertEqual(ensured.call_count, 2)

    def test_each_file_is_attempted_on_its_own(self):
        other = Path(self.tmp.name) / 'b.db'
        db._WAL_ENSURED.discard(str(other))
        try:
            with patch.object(db, '_enable_wal', return_value=True) as ensured:
                db.get_conn(self.path).close()
                db.get_conn(other).close()
            self.assertEqual(ensured.call_count, 2)
        finally:
            db._WAL_ENSURED.discard(str(other))


class ProjectSummariesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for name in ('a', 'b'):
            db.init_project_db(self.root / name / 'project.db')
        self.patch = patch.object(web, 'PROJECTS_DIR', self.root)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_the_index_opens_one_connection_per_project(self):
        calls = []
        real = db.project_index_row

        def counting(path):
            calls.append(path)
            return real(path)

        with patch.object(db, 'project_index_row', side_effect=counting), \
                patch.object(db, 'get_meta', side_effect=AssertionError('per-table helper used')):
            rows = web.project_summaries()
        self.assertEqual([r['name'] for r in rows], ['a', 'b'])
        self.assertEqual(len(calls), 2)

    def test_an_unreadable_project_is_skipped_not_fatal(self):
        bad = self.root / 'bad'
        bad.mkdir()
        (bad / 'project.db').write_bytes(b'not a sqlite database')
        rows = web.project_summaries()
        self.assertEqual([r['name'] for r in rows], ['a', 'b'])


if __name__ == '__main__':
    unittest.main()
