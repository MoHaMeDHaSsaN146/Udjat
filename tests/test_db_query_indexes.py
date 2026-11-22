"""Hot-path indexes: presence, query plan, and the lazy upgrade for old DBs.

The numeric case inserts 5,000 findings directly (not through add_finding, so
the test stays fast), drops the composite index, measures 300 dedupe lookups,
recreates it, and measures the same lookups.  It asserts a real speed-up and
the plan, not just that a CREATE INDEX statement exists.
"""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from app import db

DEDUPE = (
    "SELECT id FROM findings WHERE scan_id=? AND host_id=? "
    "AND COALESCE(endpoint_id,-1)=COALESCE(?,-1) AND kind=? AND value=? "
    "AND service_id IS ?"
)
INDEX_NAMES = ("findings_dedupe", "endpoints_scan",
               "endpoints_host_path", "matches_finding")


class QueryIndexTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="udjat-index-test-"))
        self.path = self.root / "project.db"
        db.init_project_db(self.path)
        self.scan = db.create_scan(self.path)
        self.host = db.upsert_host(self.path, "bench.test", "bench.test",
                                   self.scan)

    def tearDown(self):
        for child in sorted(self.root.glob("*"), reverse=True):
            try:
                child.unlink()
            except OSError:
                pass
        try:
            self.root.rmdir()
        except OSError:
            pass

    def _indexes(self):
        conn = db.get_conn(self.path)
        try:
            return {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'")}
        finally:
            conn.close()

    def test_new_project_has_every_hot_path_index(self):
        present = self._indexes()
        for name in INDEX_NAMES:
            self.assertIn(name, present)

    def test_old_project_gets_the_index_on_first_open(self):
        conn = db.get_conn(self.path)
        conn.execute("DROP INDEX IF EXISTS findings_dedupe")
        conn.commit()
        conn.close()
        db._INDEX_ENSURED.discard(str(self.path))
        conn = db.get_conn(self.path)
        try:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name='findings_dedupe'").fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(row)

    def test_dedupe_plan_and_speed_with_five_thousand_findings(self):
        conn = db.get_conn(self.path)
        try:
            conn.executemany(
                "INSERT INTO findings(scan_id,host_id,endpoint_id,category,"
                "kind,value,raw_json,created_at,service_id) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                [(self.scan, self.host, None, "INFO", "bench", f"v-{i}",
                  "{}", "2026-11-22T00:00:00+00:00", None)
                 for i in range(5000)])
            conn.commit()
            conn.execute("DROP INDEX IF EXISTS findings_dedupe")
            conn.commit()
            self.assertNotIn("findings_dedupe", {
                row[0] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'")})

            def measure():
                started = time.monotonic()
                for i in range(300):
                    conn.execute(DEDUPE, (self.scan, self.host, None,
                                          "bench", f"v-{i}", None)).fetchone()
                return time.monotonic() - started

            before = measure()
            conn.executescript(db.QUERY_INDEXES)
            conn.commit()
            after = measure()
            plan = [tuple(row) for row in conn.execute(
                "EXPLAIN QUERY PLAN " + DEDUPE,
                (self.scan, self.host, None, "bench", "v-1", None))]
        finally:
            conn.close()

        self.assertIn("findings_dedupe", {row[0] for row in self._plan_indexes()})
        self.assertLess(after, before * 0.5,
                        f"index did not speed up the dedupe: "
                        f"before={before:.3f}s after={after:.3f}s")
        self.assertTrue(any("findings_dedupe" in str(row) for row in plan),
                        f"planner did not choose the composite index: {plan}")

    def _plan_indexes(self):
        conn = db.get_conn(self.path)
        try:
            return [row for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name='findings_dedupe'")]
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
