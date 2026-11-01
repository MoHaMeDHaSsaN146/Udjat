"""One credential store for every project, never in the DB or a report."""
import tempfile
import unittest
from pathlib import Path

from app import credentials
from app.web import Project


class CredentialsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "p").mkdir()
        self.project = Project(name="p", root_target="t.test", project_dir=self.tmp / "p",
                               db_path=self.tmp / "p" / "project.db",
                               scope_path=self.tmp / "p" / ".scope")

    def test_roundtrip_and_location(self):
        path = credentials.save(self.project, "alice", "s3cret", "https://t.test/login")
        self.assertEqual(path.parent, self.tmp / "p")
        data = credentials.load(self.project)
        self.assertEqual((data["username"], data["password"]), ("alice", "s3cret"))

    def test_delete_and_missing(self):
        self.assertIsNone(credentials.load(self.project))
        credentials.save(self.project, "a", "b")
        self.assertTrue(credentials.delete(self.project))
        self.assertIsNone(credentials.load(self.project))

    def test_redact(self):
        self.assertEqual(credentials.redact("pw=s3cret", "s3cret"), "pw=***")


if __name__ == "__main__":
    unittest.main()
