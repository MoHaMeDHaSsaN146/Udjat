"""Print one-line health for each DVWA level project (read-only)."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFIX = sys.argv[1] if len(sys.argv) > 1 else "dvwa5-"

for level in ("low", "medium", "high", "impossible"):
    db = ROOT / "projects" / f"{PREFIX}{level}" / "project.db"
    if not db.exists():
        print(f"{level:11s} (not started)")
        continue
    c = sqlite3.connect(db)
    try:
        nf = c.execute("select count(*) from findings").fetchone()[0]
        ne = c.execute("select count(*) from endpoints").fetchone()[0]
        nm = c.execute("select count(*) from playbook_matches").fetchone()[0]
        caps = dict(c.execute("select status,count(*) from endpoint_captures group by status"))
        done = c.execute("select count(*) from scans where finished_at is not null").fetchone()[0]
        bad = [r[0] for r in c.execute(
            "select collector_name from scan_checkpoints where status='failed'")]
        print(f"{level:11s} findings={nf:3d} endpoints={ne:3d} matches={nm:3d} "
              f"caps={caps} finished={done} failed_collectors={bad}")
    finally:
        c.close()
