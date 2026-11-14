"""A/B the status-admission fix over every stored project DB.

Old behaviour (bug): status tokens are spelled `status:200` / `status:2xx`, so
the literal "status" entry in _NON_DECIDING_TOKENS never matched them and
`strong_b` admitted any pair with a status code. New behaviour: class `status`
never decides. This script replays both gates through the REAL `match_all` on
stored findings, so the delta is what an operator would have seen.

Read-only: no scan, no network, nothing written to the projects.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

PB = pe.load_playbooks()
REAL_GATE = pe._tier_gate


def old_gate(matched):
    if REAL_GATE(matched):
        return True
    return any(cls == "status" for _tok, cls, _fields in matched)


def latest_scan(project_db: Path) -> int | None:
    import sqlite3
    try:
        con = sqlite3.connect(project_db)
        row = con.execute("select max(id) from scans").fetchone()
        return row[0] if row else None
    except sqlite3.Error:
        return None


def run(project_db, gate):
    scan = latest_scan(project_db)
    if scan is None:
        return None
    findings = db.get_scan_findings(project_db, scan)
    if not findings:
        return None
    tech = pe.service_tech_map(project_db, findings)
    try:
        stats = db.get_all_playbook_stats(project_db)
    except (OSError, ValueError):
        stats = {}
    orig = pe._tier_gate
    pe._tier_gate = gate
    try:
        return pe.match_all(PB, findings, tech, stats)
    finally:
        pe._tier_gate = orig


def main() -> int:
    removed_total, added_total, touched = 0, 0, 0
    rows = []
    prefixes = tuple(sys.argv[1:]) or ("t8", "t5", "dvwa", "matrix",
                                       "gj", "ctl")
    for project_db in sorted((ROOT / "projects").glob("*/project.db")):
        if not project_db.parent.name.startswith(prefixes):
            continue
        try:
            before = run(project_db, old_gate)
            after = run(project_db, REAL_GATE)
        except Exception as exc:  # old schemas: skip, they are not reference rows
            print(f"\n{project_db.parent.name}: skipped ({exc})", flush=True)
            continue
        if before is None or after is None:
            continue
        b = {(s.playbook_id, s.hostname, s.finding_id) for s in before}
        a = {(s.playbook_id, s.hostname, s.finding_id) for s in after}
        removed, added = b - a, a - b
        if not removed and not added:
            continue
        touched += 1
        removed_total += len(removed)
        added_total += len(added)
        print(f"\n{project_db.parent.name}: {len(before)} -> {len(after)}",
              flush=True)
        for pb, host, fid in sorted(removed):
            print(f"  - {pb}  {host}  finding={fid}", flush=True)
        for pb, host, fid in sorted(added):
            print(f"  + {pb}  {host}  finding={fid}", flush=True)
    print(f"\nprojects touched: {touched}   removed={removed_total}   "
          f"added={added_total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
