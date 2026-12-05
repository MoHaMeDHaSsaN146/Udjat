"""Wordlist manager: merge ordering, sort, regex filters, SecLists discovery."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.fuzzer import words


class MergeTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.a = self.root / "a.txt"
        self.b = self.root / "b.txt"
        self.a.write_text("admin\nlogin\n# comment\n\nadmin\n", encoding="utf-8")
        self.b.write_text("login\nbackup\nadmin\n", encoding="utf-8")

    def test_default_keeps_first_seen_order_and_dedupes(self):
        dest = self.root / "merged.txt"
        count = words.merge([self.a, self.b], dest)

        self.assertEqual(count, 3)
        self.assertEqual(dest.read_text(encoding="utf-8").splitlines(),
                         ["admin", "login", "backup"])

    def test_sort_writes_a_sorted_unique_file(self):
        dest = self.root / "merged.txt"
        words.merge([self.b, self.a], dest, sort=True)

        self.assertEqual(dest.read_text(encoding="utf-8").splitlines(),
                         ["admin", "backup", "login"])

    def test_include_keeps_only_matching_lines(self):
        dest = self.root / "merged.txt"
        count = words.merge([self.a, self.b], dest, include=r"^(adm|log)")

        self.assertEqual(count, 2)
        self.assertEqual(dest.read_text(encoding="utf-8").splitlines(),
                         ["admin", "login"])

    def test_exclude_drops_matching_lines(self):
        dest = self.root / "merged.txt"
        count = words.merge([self.a, self.b], dest, exclude=r"^(admin|backup)$")

        self.assertEqual(count, 1)
        self.assertEqual(dest.read_text(encoding="utf-8").splitlines(),
                         ["login"])

    def test_invalid_regex_is_a_value_error(self):
        with self.assertRaisesRegex(ValueError, "include filter"):
            words.merge([self.a], self.root / "merged.txt", include="[")
        with self.assertRaisesRegex(ValueError, "exclude filter"):
            words.merge([self.a], self.root / "merged.txt", exclude="(")


class SecListsTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "Fuzzing" / "XSS").mkdir(parents=True)
        (self.root / "Fuzzing" / "XSS" / "xss.txt").write_text(
            "<script>\n\" onmouseover=\n", encoding="utf-8")
        (self.root / "Usernames").mkdir()
        (self.root / "Usernames" / "names.txt").write_text(
            "admin\nroot\n", encoding="utf-8")

    def test_inventory_lists_installed_files(self):
        rows = words.seclists_inventory(self.root)
        names = [row["name"] for row in rows]

        self.assertIn("seclists/Fuzzing/XSS/xss.txt", names)
        self.assertIn("seclists/Usernames/names.txt", names)
        entry = next(row for row in rows if row["name"].endswith("xss.txt"))
        self.assertEqual(entry["lines"], 2)

    def test_missing_tree_is_empty_not_an_error(self):
        self.assertEqual(words.seclists_inventory(self.root / "nope"), [])

    def test_resolve_reads_a_seclists_file_in_place(self):
        with mock.patch.object(words, "SECLISTS_ROOT", self.root):
            paths = words.resolve(["seclists/Fuzzing/XSS/xss.txt"])

        self.assertEqual(paths, [(self.root / "Fuzzing/XSS/xss.txt").resolve()])

    def test_resolve_refuses_an_escape(self):
        with mock.patch.object(words, "SECLISTS_ROOT", self.root):
            with self.assertRaisesRegex(ValueError, "escapes SecLists"):
                words.resolve(["seclists/../outside.txt"])


if __name__ == "__main__":
    unittest.main()
