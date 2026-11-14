"""Exercise the three budget-store recovery paths, including rename failure.

Before the fix, path 2 raised sqlite3.DatabaseError from Budget.__init__ -- on
the live request path -- with nothing in the log explaining that a failed
rename was the cause.
"""
import logging
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.budget import Budget  # noqa: E402

logging.basicConfig(level=logging.DEBUG, format="      %(levelname)s %(message)s")
FAIL = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (("  -> " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def corrupt(path):
    path.write_bytes(b"this is not a sqlite database, not even close" * 40)


def fresh(tmp, name="budget.sqlite3"):
    p = Path(tmp) / name
    corrupt(p)
    return p


# ---- 1. normal case: corrupt file gets quarantined -----------------------
with tempfile.TemporaryDirectory() as tmp:
    p = fresh(tmp)
    b = Budget(p, sleep=lambda s: None)
    check("1 recoverable: instance constructed", True)
    check("1 a .corrupt- copy holds the garbage",
          any(Path(tmp).glob("budget.sqlite3.corrupt-*")))
    check("1 a fresh store exists at the original path", p.exists())
    con = sqlite3.connect(p)
    try:
        ok = con.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        con.close()
    check("1 the fresh store is a real database", ok == "ok", ok)
    check("1 store answers", b.path.exists())

# ---- 2. rename refuses (the swallowed-OSError case) --------------------
with tempfile.TemporaryDirectory() as tmp:
    p = fresh(tmp)
    real_rename = Path.rename
    slept = []

    def refuse(self, target):
        if str(self).endswith("budget.sqlite3"):
            raise PermissionError(13, "Access is denied (simulated open handle)")
        return real_rename(self, target)

    Path.rename = refuse
    try:
        b = Budget(p, sleep=lambda s: slept.append(s))
        raised = None
    except Exception as exc:          # noqa: BLE001 - the point of the test
        raised = exc
        b = None
    finally:
        Path.rename = real_rename

    check("2 rename refused: no exception escapes __init__", raised is None,
          repr(raised))
    if b is not None:
        check("2 switched to a .recovered- store",
              ".recovered-" in str(b.path), str(b.path))
        check("2 recovered store works", b.path.exists())
        check("2 corrupt file left untouched for inspection", p.exists())
        check("2 retried three times", len(slept) == 2, str(slept))

# ---- 3. rename refused AND the fresh store also unusable --------------
with tempfile.TemporaryDirectory() as tmp:
    p = fresh(tmp)

    def refuse_all(self, target):
        raise PermissionError(13, "Access is denied (simulated)")

    real_rename = Path.rename
    Path.rename = refuse_all
    real_init = Budget._init_schema

    def broken_init(self):
        raise sqlite3.DatabaseError("disk I/O error (simulated)")

    Budget._init_schema = broken_init
    try:
        Budget(p, sleep=lambda s: None)
        raised = None
    except Exception as exc:          # noqa: BLE001
        raised = exc
    finally:
        Path.rename = real_rename
        Budget._init_schema = real_init

    check("3 double failure raises (fail closed, not silent)", raised is not None,
          type(raised).__name__ if raised else "nothing")
    check("3 keeps the DatabaseError type callers already catch",
          isinstance(raised, sqlite3.DatabaseError),
          type(raised).__name__ if raised else "n/a")

print()
print("FAILURES:", len(FAIL))
for n in FAIL:
    print("  -", n)
sys.exit(1 if FAIL else 0)
