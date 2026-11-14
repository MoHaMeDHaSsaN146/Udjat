import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import db, project_settings
from app.collectors import post_probe


class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.project = SimpleNamespace(project_dir=self.dir,
                                       db_path=self.dir / "project.db")
        db.init_project_db(self.project.db_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip_list(self):
        os.environ.pop("UDJAT_POST_ALLOW", None)
        project_settings.set(self.project, "post_allow", ["/a=>/b", "/c=>/d"])
        self.assertEqual(project_settings.get(self.project, "post_allow"),
                         ["/a=>/b", "/c=>/d"])
        self.assertEqual(post_probe.allowlist(self.project), ["/a=>/b", "/c=>/d"])

    def test_corrupt_file_reads_as_empty(self):
        (self.dir / "settings.json").write_text("{not json", encoding="utf-8")
        self.assertEqual(project_settings.load(self.project), {})
        self.assertEqual(post_probe.allowlist(self.project), [])

    def test_env_still_wins_for_one_off_runs(self):
        project_settings.set(self.project, "post_allow", ["/stored=>/x"])
        with mock.patch.dict(os.environ, {"UDJAT_POST_ALLOW": "/env=>/y"}):
            self.assertEqual(post_probe.allowlist(self.project), ["/env=>/y"])


if __name__ == "__main__":
    unittest.main()
