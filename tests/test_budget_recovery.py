"""A damaged request-budget store must not block every request forever.

Measured 2026-10-29: a 7-page store passed CREATE TABLE and failed
btreeInitPage() on page 5, so the damage only surfaced on the first INSERT —
on the live request path, where nothing repaired it. The store is a pacing
guard, not state worth failing closed forever over.
"""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import budget as budget_mod
from app.budget import Budget


class _Temp(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def quarantined(self):
        return sorted(p.name for p in self.dir.iterdir() if ".corrupt-" in p.name)

    def torn_page(self, path: Path) -> None:
        """Overwrite the last page with 0xFF: a torn write, not a schema issue."""
        con = sqlite3.connect(path)
        size = con.execute("PRAGMA page_size").fetchone()[0]
        pages = con.execute("PRAGMA page_count").fetchone()[0]
        con.close()
        with path.open("r+b") as fh:
            fh.seek((pages - 1) * size)
            fh.write(b"\xff" * size)


class ConstructionTests(_Temp):
    def test_a_healthy_store_is_left_alone(self):
        path = self.dir / "budget.sqlite3"
        Budget(path)
        self.assertEqual(self.quarantined(), [])
        con = sqlite3.connect(path)
        self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
        con.close()

    def test_garbage_is_quarantined_not_deleted(self):
        path = self.dir / "budget.sqlite3"
        path.write_bytes(b"this is not a database" * 10)
        Budget(path)
        self.assertTrue(self.quarantined(), "the bad file must be kept for inspection")
        con = sqlite3.connect(path)
        self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
        con.close()

    def test_a_torn_page_is_detected_before_the_first_request(self):
        path = self.dir / "budget.sqlite3"
        Budget(path)                      # valid schema
        self.torn_page(path)              # damage the b-tree behind it
        Budget(path)                      # must repair at construction
        self.assertTrue(self.quarantined())
        con = sqlite3.connect(path)
        self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
        con.close()


class LivePathTests(_Temp):
    def test_damage_during_a_request_is_repaired_once(self):
        path = self.dir / "budget.sqlite3"
        b = Budget(path)
        original = b.try_acquire
        calls = {"n": 0}

        def flaky(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise sqlite3.DatabaseError("database disk image is malformed")
            return original(*args, **kwargs)

        b.try_acquire = flaky
        token = b.acquire("shop.test", "source", {"project": "t"})
        self.assertTrue(token)
        self.assertEqual(calls["n"], 2, "exactly one retry after the repair")
        self.assertTrue(self.quarantined())

    def test_a_second_failure_raises_the_actionable_error(self):
        b = Budget(self.dir / "budget.sqlite3")
        b.try_acquire = mock.Mock(side_effect=sqlite3.DatabaseError("malformed"))
        with mock.patch.object(b, "_repair_once", return_value=False) as repair:
            with self.assertRaises(sqlite3.DatabaseError) as caught:
                b.acquire("shop.test", "source")
        self.assertEqual(repair.call_count, 1)
        self.assertIn("unusable", str(caught.exception))
        self.assertIn("UDJAT_BUDGET_DB", str(caught.exception))

    def test_contention_is_not_treated_as_damage(self):
        b = Budget(self.dir / "budget.sqlite3")
        b.try_acquire = mock.Mock(side_effect=sqlite3.OperationalError("locked"))
        with mock.patch.object(b, "_repair_once") as repair:
            with self.assertRaises(sqlite3.OperationalError):
                b.acquire("shop.test", "source")
        repair.assert_not_called()
        self.assertEqual(self.quarantined(), [])


class CliTests(_Temp):
    def test_check_reports_a_healthy_store(self):
        path = self.dir / "budget.sqlite3"
        Budget(path)
        self.assertEqual(budget_mod.main(["--check", "--path", str(path)]), 0)

    def test_check_refuses_to_repair_without_the_flag(self):
        path = self.dir / "budget.sqlite3"
        path.write_bytes(b"garbage" * 100)
        self.assertEqual(budget_mod.main(["--check", "--path", str(path)]), 2)
        self.assertEqual(self.quarantined(), [], "a check must not move files")

    def test_fix_quarantines_and_creates_a_usable_store(self):
        path = self.dir / "budget.sqlite3"
        path.write_bytes(b"garbage" * 100)
        self.assertEqual(budget_mod.main(["--fix", "--path", str(path)]), 0)
        self.assertTrue(self.quarantined())
        con = sqlite3.connect(path)
        self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
        con.close()


if __name__ == "__main__":
    unittest.main()
