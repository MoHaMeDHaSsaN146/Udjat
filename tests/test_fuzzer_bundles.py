"""Saved multi-source wordlist bundles: create, read, uniqueness, delete."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app import db


class BundleTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "project.db"
        db.init_project_db(self.db_path)

    def test_round_trip_keeps_sources_and_filters(self):
        bundle_id = db.create_bundle(
            self.db_path, "XSS-all", "xss",
            ["xss/xss.txt", "seclists/Fuzzing/XSS/XSS-Jhaddix.txt"],
            sort=True, include=r"<", exclude=r"^#")

        row = db.get_bundle(self.db_path, bundle_id)
        self.assertEqual(row["name"], "XSS-all")
        self.assertEqual(row["cls"], "xss")
        self.assertEqual(row["sort"], 1)
        self.assertEqual(row["include"], "<")
        self.assertEqual(row["exclude"], "^#")
        self.assertIn("xss/xss.txt", row["sources"])

    def test_sources_are_deduped_in_order(self):
        bundle_id = db.create_bundle(
            self.db_path, "mix", "custom", ["a.txt", "b.txt", "a.txt"])
        row = db.get_bundle(self.db_path, bundle_id)
        self.assertEqual(row["sources"], '["a.txt", "b.txt"]')

    def test_duplicate_name_and_empty_selection_are_refused(self):
        db.create_bundle(self.db_path, "one", "custom", ["a.txt"])
        with self.assertRaisesRegex(ValueError, "already exists"):
            db.create_bundle(self.db_path, "one", "custom", ["b.txt"])
        with self.assertRaisesRegex(ValueError, "at least one source"):
            db.create_bundle(self.db_path, "two", "custom", [])

    def test_list_and_delete(self):
        first = db.create_bundle(self.db_path, "a", "xss", ["a.txt"])
        second = db.create_bundle(self.db_path, "b", "lfi", ["b.txt"])

        self.assertEqual([r["name"] for r in db.list_bundles(self.db_path)],
                         ["a", "b"])
        self.assertTrue(db.delete_bundle(self.db_path, first))
        self.assertFalse(db.delete_bundle(self.db_path, first))
        self.assertEqual([r["id"] for r in db.list_bundles(self.db_path)],
                         [second])


if __name__ == "__main__":
    unittest.main()
