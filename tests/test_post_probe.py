"""post_probe must never POST without an explicit allowlist entry."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import db as appdb
from app.collectors import post_probe as m
from app.web import Project

PAGE = ('<form method="post" action="/bank/ccApply"><input name="name">'
        '<input name="passwd" type="password"></form>')


class PostProbeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "p").mkdir()
        db_path = self.tmp / "p" / "project.db"
        appdb.init_project_db(db_path)
        self.project = Project(name="p", root_target="t.test", project_dir=db_path.parent,
                               db_path=db_path, scope_path=db_path.parent / ".scope")
        # This class sets the env override in several tests. Snapshot and
        # restore the whole environment so a leftover /somewhere/else cannot
        # make the NEXT module's corrupt-settings test read an allowlist
        # (measured 2026-11-08: test_corrupt_file_reads_as_empty failed only
        # when run after this module).
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        os.environ.pop("UDJAT_POST_ALLOW", None)

    def test_no_allowlist_means_no_request(self):
        with mock.patch.object(m, "_open") as opened:
            self.assertEqual(m.run(self.project, self.tmp), [])
        opened.assert_not_called()

    def test_allowlisted_form_is_posted_once_with_marker(self):
        os.environ["UDJAT_POST_ALLOW"] = "/bank/ccApply"
        calls = []

        def fake(url, data, cookie):
            calls.append((url, data))
            return (200, PAGE) if data is None else (500, "SQLException: boom")

        with mock.patch.object(m, "_open", side_effect=fake):
            found = m.run(self.project, self.tmp)
        self.assertEqual(len(calls), 2)
        self.assertIn(b"udjat7391", calls[1][1] or b"")
        self.assertEqual([f.kind for f in found], ["error_signature_post"])

    def test_unlisted_action_is_not_posted(self):
        os.environ["UDJAT_POST_ALLOW"] = "/somewhere/else"
        with mock.patch.object(m, "_open", return_value=(200, PAGE)) as opened:
            self.assertEqual(m.run(self.project, self.tmp), [])
        self.assertEqual(opened.call_count, 1)


if __name__ == "__main__":
    unittest.main()
