"""Run the production header bridge against an existing project DB.

The bridge's only input is `endpoint_captures`, so it can be exercised on a
scan that already happened without crawling again. This copies the project DB
first: the original stays a pure scan output, and the copy is what carries the
bridge's matches.

Usage:
  run_header_bridge.py --src dvwa12-medium --dst dvwa12-medium-csp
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

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app import scan  # noqa: E402
from app.models import Project  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--dst", required=True)
    args = ap.parse_args()

    src_dir = REPO / "projects" / args.src
    dst_dir = REPO / "projects" / args.dst
    if dst_dir.exists():
        raise SystemExit(f"{dst_dir} already exists; pick another name")
    shutil.copytree(src_dir, dst_dir)

    db_path = dst_dir / "project.db"
    project = Project(name=args.dst, root_target="192.168.1.13",
                      project_dir=dst_dir, db_path=db_path,
                      scope_path=dst_dir / "scope.txt")
    conn = sqlite3.connect(db_path)
    scan_id = conn.execute("select max(id) from scans").fetchone()[0]
    conn.close()

    n = scan._bridge_security_headers(project, scan_id, pe)
    print(f"{args.src} -> {args.dst}: {n} header suggestion(s)")

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    for row in conn.execute(
            "select m.playbook_id pb, f.value val, f.raw_json raw "
            "from playbook_matches m join findings f on f.id=m.finding_id "
            "where f.kind='discovered_header' order by m.id"):
        payload = json.loads(row["raw"] or "{}")
        print(f"  {row['pb']}  {row['val']}  "
              f"relaxations={payload.get('csp_relaxations')}")
        print(f"    policy={payload.get('csp_policy')!r}")
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
