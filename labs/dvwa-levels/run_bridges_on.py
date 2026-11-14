"""Control measurement: run the round-4 bridges on a project that is NOT DVWA.

Hard Rule 8 requires every new rule to be measured on a non-DVWA target as
well as on DVWA, otherwise a rule can be "correct" only because it was shaped
around the benchmark. This copies the project DB, runs the three round-4
bridges against the stored captures, and prints what each one produced.

Usage:
  run_bridges_on.py --src eval-ginandjuice-low-20261026 --dst ctl-gj
"""
from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import playbook_engine as pe  # noqa: E402
from app import scan  # noqa: E402
from app.models import Project  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--dst", required=True)
    ap.add_argument("--keep", action="store_true",
                    help="keep the copy (default: keep, deletion is manual)")
    args = ap.parse_args()

    src_dir = REPO / "projects" / args.src
    dst_dir = REPO / "projects" / args.dst
    if dst_dir.exists():
        raise SystemExit(f"{dst_dir} already exists; pick another name")
    shutil.copytree(src_dir, dst_dir)

    db_path = dst_dir / "project.db"
    conn = sqlite3.connect(db_path)
    scan_id = conn.execute("select max(id) from scans").fetchone()[0]
    root = conn.execute("select hostname from hosts order by id limit 1").fetchone()
    conn.close()

    project = Project(name=args.dst, root_target=(root[0] if root else ""),
                      project_dir=dst_dir, db_path=db_path,
                      scope_path=dst_dir / "scope.txt")

    print(f"== {args.src} (scan {scan_id}, root {root[0] if root else '?'})")
    for label, fn in (("cookie", scan._bridge_session_and_csrf),
                      ("header", scan._bridge_security_headers)):
        n = fn(project, scan_id, pe)
        print(f"   {label:<7} {n} suggestion(s)")

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "select m.playbook_id pb, f.kind, f.value val, f.raw_json raw "
        "from playbook_matches m join findings f on f.id=m.finding_id "
        "where f.kind in ('discovered_cookie','discovered_header') "
        "order by m.id").fetchall()
    for r in rows:
        payload = json.loads(r["raw"] or "{}")
        extra = payload.get("csp_relaxations") or payload.get("cookie_samesite")
        print(f"   - {r['pb']:<34} {r['kind']:<18} {r['val']}")
        if extra:
            print(f"       {extra}")
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
