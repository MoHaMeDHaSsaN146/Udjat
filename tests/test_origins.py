import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from app import db, origins


class OriginsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "project.db"
        db.init_project_db(self.db_path)
        self.project = SimpleNamespace(db_path=self.db_path)

    def tearDown(self):
        self._tmp.cleanup()

    def test_base_url_change_propagates_to_target_and_seed(self):
        db.set_meta(self.db_path, "base_url", "http://10.0.0.5:3000")
        self.assertEqual(
            origins.target_url(self.project, "10.0.0.5", "/rest?q=1"),
            "http://10.0.0.5:3000/rest?q=1",
        )
        self.assertEqual(
            origins.seed_urls(self.project, "10.0.0.5", "/"),
            ["http://10.0.0.5:3000/"],
        )

        # The target moves; collectors must read the new origin, not a cached
        # host or a default port.
        db.set_meta(self.db_path, "base_url", "http://10.0.0.9:4000")
        self.assertEqual(
            origins.target_url(self.project, "10.0.0.9", "/x"),
            "http://10.0.0.9:4000/x",
        )
        self.assertIsNone(origins.target_url(self.project, "10.0.0.5", "/x"))

    def test_no_declared_origin_keeps_scheme_fallback(self):
        self.assertEqual(
            origins.seed_urls(self.project, "example.test", "/a"),
            ["https://example.test/a", "http://example.test/a"],
        )


if __name__ == "__main__":
    unittest.main()
