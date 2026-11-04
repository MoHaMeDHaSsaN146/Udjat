"""SecLists is optional; when present it must appear in the inventory."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.fuzzer import words


class TestSecListsDetection(unittest.TestCase):
    def test_inventory_and_resolve(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "seclists"
            rel = "Discovery/Web-Content/common.txt"
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text("admin\nlogin\n# comment\n", encoding="utf-8")
            with patch.object(words, "SECLISTS_ROOT", root):
                inventory = words.list_wordlists()
                self.assertEqual(
                    [w["name"] for w in inventory["seclists"]],
                    ["seclists/" + rel])
                self.assertEqual(inventory["seclists"][0]["lines"], 2)
                self.assertEqual(words.resolve(["seclists/" + rel]),
                                 [target.resolve()])

                with self.assertRaises(ValueError):
                    words.resolve(["seclists/../../etc/passwd"])

    def test_missing_root_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(words, "SECLISTS_ROOT", Path(tmp) / "absent"):
                self.assertEqual(words.list_wordlists()["seclists"], [])


if __name__ == "__main__":
    unittest.main()
