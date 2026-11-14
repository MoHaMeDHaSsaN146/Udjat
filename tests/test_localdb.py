import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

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


if __name__ == "__main__":
    unittest.main()
