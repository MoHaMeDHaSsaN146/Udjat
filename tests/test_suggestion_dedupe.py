"""The suggestions queue shows slots, not finding rows (operator directive 2026-11-10).

The PracticeB lab queued 484 pending suggestions for 181 real (path, param,
playbook) slots. A verdict belongs to the slot, so the queue must fold the
duplicates instead of asking the operator to decide the same probe four times.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from app import db
from app import playbook_engine as pe


def _match(match_id, *, path="/x.php", param="name", playbook="dalfox-xss-probe",
           host="example.test", status="suggested"):
    return {
        "match_id": match_id, "playbook_id": playbook, "status": status,
        "hostname": host, "endpoint_path": None,
        "raw_json": json.dumps({"path": path, "param": param}),
    }


class SuggestionSlotTests(unittest.TestCase):
    def test_same_route_and_param_is_one_slot(self):
        a = pe.suggestion_slot(_match(1, path="/xss.php", param="name"))
        b = pe.suggestion_slot(_match(2, path="/xss.php?name=1", param="name"))
        self.assertEqual(a, b)

    def test_parameter_and_playbook_split_the_slot(self):
        base = pe.suggestion_slot(_match(1, param="name"))
        self.assertNotEqual(base, pe.suggestion_slot(_match(2, param="date")))
        self.assertNotEqual(
            base, pe.suggestion_slot(_match(3, playbook="sqlmap-injection-probe")))

    def test_fold_keeps_the_newest_and_maps_the_rest(self):
        rows = [_match(10), _match(12), _match(11, path="/other.php")]
        groups, duplicate_of = pe.fold_suggestions(rows)
        self.assertEqual(len(groups), 2)
        self.assertEqual(duplicate_of, {10: 12})

    def test_decided_row_anchors_its_slot(self):
        rows = [_match(10), _match(12, status="executed")]
        groups, duplicate_of = pe.fold_suggestions(rows)
        self.assertEqual(len(groups), 0)
        self.assertEqual(duplicate_of, {10: 12})

    def test_approved_and_executed_both_anchor(self):
        rows = [_match(5), _match(7, status="approved")]
        _groups, duplicate_of = pe.fold_suggestions(rows)
        self.assertEqual(duplicate_of, {5: 7})

    def test_rejected_row_does_not_anchor(self):
        rows = [_match(10), _match(12, status="rejected")]
        groups, duplicate_of = pe.fold_suggestions(rows)
        self.assertEqual(len(groups), 1)
        self.assertEqual(duplicate_of, {})


class CollapseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "project.db"
        db.init_project_db(self.db_path)
        conn = db.get_conn(self.db_path)
        conn.execute("INSERT INTO scans(started_at, status) VALUES(?, 'done')",
                     (db.now_iso(),))
        self.scan_id = int(conn.execute("SELECT id FROM scans").fetchone()[0])
        conn.commit()
        conn.close()
        self.host_id = db.upsert_host(self.db_path, "example.test", "example.test",
                                      self.scan_id)

    def tearDown(self):
        self.tmp.cleanup()

    def _match_id(self, path="/xss.php", param="name", playbook="dalfox-xss-probe"):
        # Two separate finding rows for one slot is exactly how the duplicate
        # suggestions appear in a real project, so each call gets its own row.
        self._n = getattr(self, "_n", 0) + 1
        raw = json.dumps({"path": path, "param": param})
        fid = db.add_finding(self.db_path, self.scan_id, self.host_id, None,
                             "INPVAL", "discovered_param",
                             f"example.test{path} ? {param} #{self._n}", raw)
        return db.add_match(self.db_path, fid, playbook, "suggested")

    def test_collapse_rejects_only_the_older_duplicate(self):
        older = self._match_id()
        newer = self._match_id()
        other = self._match_id(param="date")
        groups, duplicate_of = pe.fold_suggestions(
            db.list_matches(self.db_path, "suggested"))
        self.assertEqual(len(groups), 2)
        reasons = {mid: f"duplicate of #{keep}" for mid, keep in duplicate_of.items()}
        self.assertEqual(db.reject_suggested_matches(self.db_path, reasons), 1)
        states = {row["match_id"]: row["status"]
                  for row in db.list_matches(self.db_path)}
        self.assertEqual(states[older], "rejected")
        self.assertEqual(states[newer], "suggested")
        self.assertEqual(states[other], "suggested")

    def test_collapse_maps_stale_rows_onto_an_executed_slot(self):
        executed = self._match_id(param="date")
        db.set_match_executed(self.db_path, executed, "verdict=not_found")
        stale = self._match_id(param="date")
        groups, duplicate_of = pe.fold_suggestions(
            db.list_matches(self.db_path, None, limit=None))
        self.assertEqual(len(groups), 0)
        self.assertEqual(duplicate_of, {stale: executed})
        self.assertEqual(db.reject_suggested_matches(
            self.db_path, {stale: f"duplicate of #{executed}"}), 1)
        states = {row["match_id"]: row["status"]
                  for row in db.list_matches(self.db_path)}
        self.assertEqual(states[executed], "executed")
        self.assertEqual(states[stale], "rejected")

    def test_decided_match_is_never_rewritten(self):
        done = self._match_id()
        db.set_match_executed(self.db_path, done, "verdict=confirmed")
        self.assertEqual(db.reject_suggested_matches(
            self.db_path, {done: "duplicate of #1"}), 0)


if __name__ == "__main__":
    unittest.main()
