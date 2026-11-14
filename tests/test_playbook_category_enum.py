"""Guard: no shipped playbook may be silently dead on the category enum.

Five drafts (`opencode4-cors-*`) sat on disk with `category: CORS`, which is
not a WSTG category. `load_playbooks_with_errors` skipped them one by one at
import time, so the library quietly read 311 of 316 files and nothing failed.
The five were mapped to CONFIG (their sibling `opencode3-cors-credentials`
already carries CONFIG) rather than adding CORS to the enum.

These tests pin the three facts that make that mapping safe:

  * the whole library on disk loads — a skipped file is a test failure, so the
    next dead draft cannot hide;
  * the five drafts are present, on CONFIG, still tier=draft;
  * category is a label, not a scoring input — two playbooks that differ only
    in `category` inventory identical evidence. If that ever stops being true,
    the "CONFIG is semantically closest" decision has to be revisited.
"""

import unittest
from pathlib import Path

from app import playbook_engine as pe
from app.config import PLAYBOOKS_DIR, PLAYBOOKS_DRAFTS_DIR, WSTG_CATEGORIES

CORS_DRAFTS = [
    "opencode4-cors-expose-headers-wildcard",
    "opencode4-cors-http-origin",
    "opencode4-cors-methods-wildcard",
    "opencode4-cors-null-origin",
    "opencode4-cors-wildcard-credentials",
]


def _yaml_on_disk():
    return sorted(p for d in (PLAYBOOKS_DIR, PLAYBOOKS_DRAFTS_DIR)
                  if Path(d).is_dir() for p in Path(d).glob("*.yaml"))


class LibraryLoadsTest(unittest.TestCase):
    def test_no_yaml_file_is_skipped(self):
        valid, invalid = pe.load_playbooks_with_errors()
        self.assertEqual(
            [], invalid,
            "files on disk that the loader skips (dead on a schema rule): "
            f"{invalid}")
        self.assertEqual(len(_yaml_on_disk()), len(valid),
                         "every *.yaml on disk must contribute a playbook")

    def test_cors_drafts_load_as_config(self):
        lib = {pb.id: pb for pb in pe.load_playbooks()}
        for pid in CORS_DRAFTS:
            self.assertIn(pid, lib, f"{pid} did not load")
            pb = lib[pid]
            self.assertEqual("CONFIG", pb.category)
            self.assertEqual("draft", pb.tier, "promotion must not raise the tier")
            self.assertFalse(pb.auto_try, "a strategy draft must not auto-run")

    def test_cors_is_still_not_a_wstg_category(self):
        # Mapping beats widening: adding CORS to the enum would make five
        # labels that no other tool or report understands, and would hide the
        # fact that the loader accepted an unknown class.
        self.assertNotIn("CORS", WSTG_CATEGORIES)

    def test_unknown_category_still_rejected(self):
        with self.assertRaises(ValueError):
            pe.Playbook.model_validate({
                "id": "t-bad-category", "category": "CORS",
                "trigger": {"indicator": "x", "context": "y"}})


class CategoryIsALabelTest(unittest.TestCase):
    def test_category_does_not_change_playbook_evidence(self):
        base = {
            "id": "t-label-only",
            "trigger": {"indicator": "Access-Control-Allow-Origin reflects a "
                                     "foreign Origin with credentials",
                        "context": "GET / with Origin: https://evil.example"},
            "technique": "One GET; read ACAO and ACAC only.",
            "keywords": ["cors", "origin", "credentials"],
        }
        as_config = pe.Playbook.model_validate({**base, "category": "CONFIG"})
        as_client = pe.Playbook.model_validate({**base, "category": "CLIENT"})
        self.assertEqual(pe._playbook_evidence(as_config),
                         pe._playbook_evidence(as_client))


if __name__ == "__main__":
    unittest.main()
