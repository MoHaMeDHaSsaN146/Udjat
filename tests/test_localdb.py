import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import localdb


class LocalDbTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project_dir = self.root / "proj"
        self.project_dir.mkdir()
        self.db = self.project_dir / "project.db"
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE t (v TEXT)")
        con.execute("INSERT INTO t VALUES ('old')")
        con.commit()
        con.close()
        self.project = SimpleNamespace(project_dir=self.project_dir, db_path=self.db)
        localdb.local_dir = lambda: self.root / "local"
        (self.root / "local").mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def values(self):
        con = sqlite3.connect(self.db)
        try:
            return [row[0] for row in con.execute("SELECT v FROM t ORDER BY rowid")]
        finally:
            con.close()

    def test_scan_writes_local_then_exports(self):
        with localdb.local_scan(self.project) as path:
            self.assertEqual(Path(path).parent, self.root / "local")
            con = sqlite3.connect(path)
            con.execute("INSERT INTO t VALUES ('new')")
            con.commit()
            con.close()
        self.assertEqual(self.values(), ["old", "new"])
        self.assertEqual(self.project.db_path, self.db)
        self.assertFalse((self.project_dir / localdb.JOURNAL).exists())

    def test_disabled_uses_project_db(self):
        with localdb.local_scan(self.project, enabled=False) as path:
            self.assertEqual(Path(path), self.db)

    def test_recover_exports_newest_local_copy(self):
        local = localdb.local_path(self.db)
        localdb._backup(self.db, local)
        con = sqlite3.connect(local)
        con.execute("INSERT INTO t VALUES ('crashed')")
        con.commit()
        con.close()
        localdb._write_journal(self.project_dir, "syncing", local=str(local),
                               target=str(self.db))
        self.assertEqual(localdb.recover(self.project), "recovered")
        self.assertIn("crashed", self.values())
        self.assertFalse((self.project_dir / localdb.JOURNAL).exists())

    def test_journal_without_local_is_cleared(self):
        localdb._write_journal(self.project_dir, "scanning",
                               local=str(self.root / "gone.db"), target=str(self.db))
        self.assertIsNone(localdb.recover(self.project))
        self.assertFalse((self.project_dir / localdb.JOURNAL).exists())

    def _failing_export(self):
        real_backup = localdb._backup
        real_replace = os.replace
        target = self.db.resolve()

        def backup(src, dst):
            if Path(dst).resolve() == target:
                raise OSError(28, "No space left on device")
            return real_backup(src, dst)

        def replace(src, dst):
            if Path(dst).resolve() == target:
                raise OSError(28, "No space left on device")
            return real_replace(src, dst)

        return (mock.patch.object(localdb, "_backup", side_effect=backup),
                mock.patch.object(localdb.os, "replace", side_effect=replace),
                mock.patch.object(localdb.time, "sleep"))

    def test_failed_export_keeps_journal_and_recovers_next_scan(self):
        patches = self._failing_export()
        for patcher in patches:
            patcher.start()
        try:
            with self.assertRaises(OSError):
                with localdb.local_scan(self.project) as path:
                    con = sqlite3.connect(path)
                    con.execute("INSERT INTO t VALUES ('new')")
                    con.commit()
                    con.close()
        finally:
            for patcher in patches:
                patcher.stop()

        state = json.loads((self.project_dir / localdb.JOURNAL).read_text())
        self.assertEqual(state["phase"], "failed")
        self.assertEqual(Path(state["local"]), localdb.local_path(self.db))
        self.assertEqual(Path(state["target"]), self.db)
        self.assertIn("No space left on device", state["error"])
        self.assertEqual(self.values(), ["old"])
        local = sqlite3.connect(localdb.local_path(self.db))
        try:
            self.assertEqual([row[0] for row in local.execute(
                "SELECT v FROM t ORDER BY rowid")], ["old", "new"])
        finally:
            local.close()

        # The next run retries the saved export automatically before it is
        # allowed to copy the project DB over the newest local copy.
        with localdb.local_scan(self.project):
            pass
        self.assertEqual(self.values(), ["old", "new"])
        self.assertFalse((self.project_dir / localdb.JOURNAL).exists())

    def test_failed_recovery_keeps_journal_and_newest_copy(self):
        local = localdb.local_path(self.db)
        localdb._backup(self.db, local)
        con = sqlite3.connect(local)
        con.execute("INSERT INTO t VALUES ('crashed')")
        con.commit()
        con.close()
        localdb._write_journal(self.project_dir, "failed", local=str(local),
                               target=str(self.db), error="previous failure")

        patches = self._failing_export()
        for patcher in patches:
            patcher.start()
        try:
            with self.assertRaises(localdb.LocalDbError):
                localdb.recover(self.project)
        finally:
            for patcher in patches:
                patcher.stop()

        state = json.loads((self.project_dir / localdb.JOURNAL).read_text())
        self.assertEqual(state["phase"], "failed")
        self.assertIn("No space left on device", state["error"])
        self.assertEqual(self.values(), ["old"])
        con = sqlite3.connect(local)
        try:
            self.assertEqual([row[0] for row in con.execute(
                "SELECT v FROM t ORDER BY rowid")], ["old", "crashed"])
        finally:
            con.close()


if __name__ == "__main__":
    unittest.main()
