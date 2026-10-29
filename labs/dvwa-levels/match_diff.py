"""What suggestions did one tag add or lose relative to another?

A recall gain is only half the story: every extra suggestion is also a new
claim. This prints the (playbook, endpoint) pairs that appeared and vanished
between two tags, per level, so a change can be judged on both sides.

Usage:
  match_diff.py --before dvwa11- --after dvwa12-
"""
from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def pairs(project: str) -> set[tuple[str, str, str]]:
    db = REPO / "projects" / project / "project.db"
    if not db.exists():
        return set()
    conn = sqlite3.connect(db)
    try:
        return {
            (str(r[0]), str(r[1] or ""), str(r[2] or ""))
            for r in conn.execute(
                "select m.playbook_id, e.path, f.kind "
                "from playbook_matches m join findings f on f.id = m.finding_id "
                "left join endpoints e on e.id = f.endpoint_id")
        }
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--levels", default="low,medium,high,impossible")
    args = ap.parse_args()
    for level in [x.strip() for x in args.levels.split(",") if x.strip()]:
        before = pairs(f"{args.before}{level}")
        after = pairs(f"{args.after}{level}")
        added = sorted(after - before)
        lost = sorted(before - after)
        print(f"\n{level}: {len(before)} -> {len(after)} matches "
              f"(+{len(added)} / -{len(lost)})")
        for pb, path, kind in added:
            print(f"  + {pb:<52} {path} ({kind})")
        for pb, path, kind in lost:
            print(f"  - {pb:<52} {path} ({kind})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
