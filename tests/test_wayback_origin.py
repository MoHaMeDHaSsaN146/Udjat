import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from app import db
from app.collectors.wayback_urls import _same_origin


class WaybackOriginTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "project.db"
        db.init_project_db(self.db_path)
        self.project = SimpleNamespace(db_path=self.db_path)

    def tearDown(self):
        self._tmp.cleanup()

    def test_only_the_declared_scheme_host_and_port_are_kept(self):
        db.set_meta(self.db_path, "base_url", "http://192.168.1.4:3000")
        self.assertTrue(_same_origin("http://192.168.1.4:3000/iisstart.asp", self.project))
        self.assertFalse(_same_origin("http://192.168.1.4:80/iisstart.asp", self.project))
        self.assertFalse(_same_origin("https://192.168.1.4:3000/iisstart.asp", self.project))
        self.assertFalse(_same_origin("http://192.168.1.4:3001/iisstart.asp", self.project))

    def test_without_declared_origin_the_legacy_filter_is_unchanged(self):
        self.assertTrue(_same_origin("http://192.168.1.4:80/legacy", self.project))


if __name__ == "__main__":
    unittest.main()
