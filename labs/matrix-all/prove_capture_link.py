"""Prove the link: an unfinished capture is a missing suggestion, not just a row.

The harness kills the lab when `run_scan` returns; whatever is still in the
capture queue then never gets a response block. This script shows the
consequence on a *frozen* snapshot, with no scan involved: flip one endpoint's
capture row to `pending` in a copy of the database and watch its suggestion
disappear.

    python labs/matrix-all/prove_capture_link.py \
        --db labs/matrix-all/snapshots/exact-206-0157.db --path /metrics
"""
from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402


def suggestions_for(db_path: Path, scan_id: int) -> dict[str, list[str]]:
    findings = db.get_scan_findings(db_path, scan_id)
    playbooks = list(pe.load_playbooks())
    out: dict[str, list[str]] = {}
    for suggestion in pe.match_all(playbooks, findings):
        path = (suggestion.finding_value or "").split("?")[0]
        out.setdefault(path, []).append(suggestion.playbook_id)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--path", default="/metrics")
    args = ap.parse_args()

    src = Path(args.db)
    tmp = Path(tempfile.mkdtemp(prefix="udjat-capture-link-")) / "project.db"
    shutil.copy2(src, tmp)
    con = sqlite3.connect(tmp)
    scan_id = list(con.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1"))[0][0]
    rows = list(con.execute(
        "SELECT c.endpoint_id, c.status FROM endpoint_captures c "
        "WHERE c.path = ?", (args.path,)))
    print(f"{args.path}: capture rows {rows}")

    before = suggestions_for(tmp, scan_id)
    print(f"before: {len(before.get(args.path, []))} suggestion(s) on {args.path}: "
          f"{before.get(args.path)}")

    for endpoint_id, status in rows:
        if status in ("captured", "error"):
            con.execute("UPDATE endpoint_captures SET status='pending', anon_json=NULL, "
                        "auth_json=NULL WHERE endpoint_id=?", (endpoint_id,))
    con.commit()
    con.close()

    after = suggestions_for(tmp, scan_id)
    print(f"after : {len(after.get(args.path, []))} suggestion(s) on {args.path}: "
          f"{after.get(args.path)}")
    print(f"total suggestions: {sum(len(v) for v in before.values())} -> "
          f"{sum(len(v) for v in after.values())}")

    findings = db.get_scan_findings(tmp, scan_id)
    for finding in findings:
        if (finding.get("endpoint_path") or "").split("?")[0] == args.path:
            raw = json.loads(finding["raw_json"] or "{}")
            print(f"  finding {finding['id']} kind={finding['kind']} "
                  f"has_response={'response' in raw} "
                  f"anon_status={(raw.get('response') or {}).get('anon', {}).get('status')}")
    print(f"temp copy: {tmp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
