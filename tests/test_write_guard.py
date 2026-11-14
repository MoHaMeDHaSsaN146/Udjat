"""A project DB that cannot be written must stop a scan, not silence it."""
import os
import tempfile
import unittest
from pathlib import Path

from app import db


class ProbeWriteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "project.db"
        db.init_project_db(self.path)
        db.set_meta(self.path, "probe-seed", "1")   # creates the WAL

    def tearDown(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(str(self.path) + suffix, 0o644)
            except OSError:
                pass
        self.tmp.cleanup()

    def test_writable_database_passes(self):
        db.probe_write(self.path)          # must not raise
        self.assertIsNone(db.get_meta(self.path, "__write_probe__"))

    def test_readonly_wal_is_repaired_or_refused(self):
        wal = Path(str(self.path) + "-wal")
        if not wal.exists():
            self.skipTest("no -wal file on this platform")
        os.chmod(wal, 0o444)
        try:
            db.probe_write(self.path)
        except db.WriteBlocked as exc:
            self.assertIn("rejects writes", str(exc))
            self.assertIn("permissions", str(exc))
        else:
            # The repair path ran: the file must really be writable again,
            # otherwise the "pass" would be a lie.
            self.assertTrue(os.stat(wal).st_mode & 0o200)
            db.probe_write(self.path)


if __name__ == "__main__":
    unittest.main()
