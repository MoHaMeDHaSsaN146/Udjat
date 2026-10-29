"""Replay only the matcher half of the r3 queue after the G-9 fix.

The r3 project mixes two producers in `playbook_matches`:

* the form/param bridge, which writes its 14 rows directly while it inspects
  stored forms (no matcher involved), and
* `match_and_record`, which writes the six rows derived from stored findings
  (the Apache banner's five and the Swagger document's one).

This script copies the project, deletes only the matcher-produced rows (the
bridge's `discovered_param` findings are left untouched), re-runs the matcher
read-only against the stored findings, and compares the queue. No network, no
mutation of the original project, no live target.

    python labs/real-world/tf-r1/replay_g9.py
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from app import db, playbook_engine, scan  # noqa: E402

SRC = ROOT / "projects" / "testfire-kali-r3"
DST = ROOT / "projects" / "testfire-kali-r3-g9"
OUT = ROOT / "labs" / "real-world" / "tf-r1" / "g9-replay.json"

WRONG = {
    "cve-2023-27524-apache-superset-default-secret-key-session-si",
    "cve-2021-41773-apache-http-server-2-4-49-path-traversal",
    "cve-2017-5638-apache-struts-2-content-type-parser-expression",
    "opencode4-apache-server-status",
}


def matches(path: Path) -> list[dict]:
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    rows = con.execute("""
        select m.playbook_id, f.kind, f.value
        from playbook_matches m join findings f on f.id = m.finding_id
        order by m.playbook_id, f.value
    """).fetchall()
    con.close()
    return [dict(r) for r in rows]


def main() -> int:
    if DST.exists():
        shutil.rmtree(DST)
    shutil.copytree(SRC, DST)
    before = matches(DST / "project.db")

    con = sqlite3.connect(DST / "project.db")
    # Only matcher rows say "matched ..."; both the form/param bridge and the
    # coverage bridge prefix their rows with "[scan N] ... bridge:". Deleting
    # by finding kind would also remove the coverage bridge's upload row.
    removed = con.execute("""
        delete from playbook_matches where result like 'matched %'
    """).rowcount
    con.commit()
    con.close()

    project = scan.Project(
        name=DST.name, root_target="demo.testfire.net", project_dir=DST,
        db_path=DST / "project.db", scope_path=DST / ".scope")
    added = playbook_engine.match_and_record(project, 1)
    after = matches(DST / "project.db")

    before_ids = sorted({r["playbook_id"] for r in before})
    after_ids = sorted({r["playbook_id"] for r in after})
    tech_after = [r for r in after if r["kind"] == "tech"]
    report = {
        "source": SRC.relative_to(ROOT).as_posix(),
        "copy": DST.relative_to(ROOT).as_posix(),
        "matcher_rows_removed_before_replay": removed,
        "before_total": len(before),
        "after_total": len(after),
        "before_playbooks": before_ids,
        "after_playbooks": after_ids,
        "removed_playbooks": sorted(set(before_ids) - set(after_ids)),
        "added_playbooks": sorted(set(after_ids) - set(before_ids)),
        "wrong_product_still_present": sorted(
            WRONG & {r["playbook_id"] for r in after}),
        "tech_finding_suggestions_after": tech_after,
        "suggestions_returned_this_run": [
            {"playbook_id": s.playbook_id, "value": s.finding_value,
             "score": s.score}
            for s in added
        ],
    }
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if not report["wrong_product_still_present"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
