"""The authorized bWAPP mapping table must stay complete and fail closed."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from app import checks

ROOT = Path(__file__).resolve().parents[1]
TABLE = json.loads((ROOT / "labs" / "bwapp" / "mapping-2026-11-12.json")
                   .read_text(encoding="utf-8"))
STATUSES = {"mapped", "stored_phase", "sqli_phase", "excluded_safety",
            "not_applicable", "no_generic_check", "blocked_environment",
            "blocked_human", "assisted_only", "already_confirmed"}


class MappingTableTest(unittest.TestCase):
    def test_the_authorized_table_has_all_63_rows(self):
        self.assertEqual(len(TABLE["entries"]), 63)

    def test_every_bug_id_is_unique(self):
        ids = [entry["bug_id"] for entry in TABLE["entries"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_status_is_explicit(self):
        for entry in TABLE["entries"]:
            self.assertIn(entry["status"], STATUSES, entry)

    def test_every_mapped_playbook_has_an_automated_check(self):
        for entry in TABLE["entries"]:
            if entry["status"] == "mapped":
                self.assertTrue(checks.is_automated(entry["playbook"]), entry)

    def test_the_denominator_exclusions_cover_every_safety_row(self):
        excluded = set(TABLE["excluded_denominator"])
        marked = {entry["bug_id"] for entry in TABLE["entries"]
                  if entry["status"] == "excluded_safety"}
        self.assertTrue(marked <= excluded)
        # Two command-injection rows and two buffer-overflow rows were already
        # confirmed through a different class, so they are not among the 63
        # route-only rows, but RCE/DoS still leaves them out of the denominator.
        # LDAP row 6 was added by the 2026-11-13 operator decision.
        self.assertTrue({8, 9, 104, 105} <= excluded)
        self.assertIn(6, excluded)
        self.assertEqual(len(excluded), 15)

    def test_no_safety_excluded_row_is_scheduled_for_execution(self):
        for entry in TABLE["entries"]:
            if entry["bug_id"] in TABLE["excluded_denominator"]:
                self.assertNotEqual(entry["status"], "mapped", entry)
                self.assertNotEqual(entry["status"], "stored_phase", entry)
                self.assertNotEqual(entry["status"], "sqli_phase", entry)

    def test_the_three_recovered_rows_are_recorded(self):
        by_id = {entry["bug_id"]: entry for entry in TABLE["entries"]}
        for bug_id in (55, 56, 93):
            self.assertEqual(by_id[bug_id]["status"], "already_confirmed")
            self.assertIn("confirmed", by_id[bug_id]["reason"])

    def test_every_mapped_route_is_loopback_or_lab_relative(self):
        for entry in TABLE["entries"]:
            self.assertTrue(entry["route"].startswith("/"), entry)


if __name__ == "__main__":
    unittest.main()
