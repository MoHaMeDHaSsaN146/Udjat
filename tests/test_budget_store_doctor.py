"""The store doctor must not inherit the failure it exists to repair.

`app/budget.py:main` opened the store with a bare `sqlite3.connect(path)` and ran
`PRAGMA quick_check` with no bound on the check itself. The implicit connect
timeout is 5s, so a *locked* store was already bounded — what was not bounded
was the scan: a half-copied or pathological file can keep `quick_check` busy
indefinitely, and an OS-level stall on a hung mount is not covered by any SQLite
timeout at all. That is the file the operator runs `--check` on precisely
because it is already stuck (PracticeB left one behind).

`check_store` now makes both bounds explicit and testable: the lock wait
(SQLite busy timeout) and the check itself (progress-handler deadline).
"""

import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from app import budget


def _fresh_store(root: Path) -> Path:
    path = root / "store.sqlite3"
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE permits(host TEXT)")
        con.commit()
        # The real store is WAL, where a reader is never blocked by a writer.
        # The failure this guards against is a *rollback-journal* store left
        # locked (or a file replaced under a live handle), so the test pins the
        # journal mode that can actually block.
        con.execute("PRAGMA journal_mode=DELETE")
    finally:
        con.close()
    return path


class StoreDoctorTests(unittest.TestCase):
    def test_a_healthy_store_reports_healthy(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _fresh_store(Path(tmp))
            self.assertEqual(budget.check_store(path), ("healthy", ""))

    def test_a_locked_store_is_reported_instead_of_awaited(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _fresh_store(Path(tmp))
            writer = sqlite3.connect(path, timeout=5)
            writer.execute("BEGIN EXCLUSIVE")
            writer.execute("INSERT INTO permits VALUES('held')")
            try:
                started = time.monotonic()
                state, detail = budget.check_store(path, timeout=0.5, deadline=5)
                took = time.monotonic() - started
            finally:
                writer.rollback()
                writer.close()
            self.assertEqual(state, "unusable")
            self.assertIn("locked", detail.lower())
            # The point of the fix: bounded, not "eventually".
            self.assertLess(took, 5, f"check_store waited {took:.1f}s on a lock")

    def test_a_corrupt_file_is_reported_not_crashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "store.sqlite3"
            path.write_bytes(b"this is not a database\n" * 200)
            state, detail = budget.check_store(path, timeout=0.5, deadline=5)
            self.assertEqual(state, "unusable")
            self.assertIn("unreadable", detail.lower())

    def test_the_cli_check_exits_two_without_hanging(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _fresh_store(Path(tmp))
            writer = sqlite3.connect(path, timeout=5)
            writer.execute("BEGIN EXCLUSIVE")
            writer.execute("INSERT INTO permits VALUES('held')")
            try:
                started = time.monotonic()
                code = budget.main(["--check", "--path", str(path)])
                took = time.monotonic() - started
            finally:
                writer.rollback()
                writer.close()
            # The CLI uses the production timeout, so it may wait up to 10s for
            # the lock; what it must never do is wait forever.
            self.assertEqual(code, 2)
            self.assertLess(took, budget.STORE_CHECK_TIMEOUT + budget.STORE_CHECK_DEADLINE + 5)


if __name__ == "__main__":
    unittest.main()
