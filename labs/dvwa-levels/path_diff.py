"""Diff the discovered paths between two tags of the same DVWA level.

Usage:
  path_diff.py --level high --before dvwa11- --after dvwa12-
"""
from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def paths(project: str) -> set[str]:
    db = REPO / "projects" / project / "project.db"
    if not db.exists():
        return set()
    conn = sqlite3.connect(db)
    try:
        return {str(r[0]) for r in conn.execute("select distinct path from endpoints")}
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--levels", default="low,medium,high,impossible")
    args = ap.parse_args()
    for level in [x.strip() for x in args.levels.split(",") if x.strip()]:
        before = paths(f"{args.before}{level}")
        after = paths(f"{args.after}{level}")
        if not before and not after:
            print(f"{level}: no projects")
            continue
        added = sorted(after - before)
        lost = sorted(before - after)
        print(f"\n{level}: {len(before)} -> {len(after)} paths "
              f"(+{len(added)} / -{len(lost)})")
        for p in added:
            print(f"  + {p}")
        for p in lost:
            print(f"  - {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
