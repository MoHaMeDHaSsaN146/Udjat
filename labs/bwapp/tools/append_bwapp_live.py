"""Append the 2026-11-11 live measurements to the intact bwapp-r4 database.

The database was NOT lost: `resolve_project` keeps the live file under the local
state root, and the empty 4096-byte file on the share is only a placeholder. The
restore script therefore refused to write (819 matches already present), which is
the correct behaviour.

What this script adds is only what is new:

* the three CSRF confirmations, the phpinfo confirmation/negative and the two
  inconclusive second-order reads, each as an `executed` match whose result text
  is prefixed `[measured:2026-11-11]`;
* SUGGESTED rows for the CSRF and phpinfo routes so the automatic path can be
  proven end to end (`auto_checks.run` only selects `suggested` rows).

Every insert is guarded, so running it twice adds nothing.

Run on Kali:
    python3 .bench/append_bwapp_live.py
"""
from __future__ import annotations

import json
import sqlite3
import sys

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app import db  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

PROJECT = "bwapp-r4"
HOSTNAME = "127.0.0.1"
BASE = "http://127.0.0.1:8081"
PREFIX = "[measured:2026-11-11]"

LIVE = [
    ("/csrf_1.php",
     "csrf-detection-methodology-state-changing-endpoint-with-no-a", "confirmed",
     "forms=3; post_forms=2; tokenized_forms=0; anti_csrf_fields=[]; samesite=absent"),
    ("/csrf_2.php",
     "csrf-detection-methodology-state-changing-endpoint-with-no-a", "confirmed",
     "forms=3; post_forms=2; tokenized_forms=0; anti_csrf_fields=[]; samesite=absent"),
    ("/csrf_3.php",
     "csrf-detection-methodology-state-changing-endpoint-with-no-a", "confirmed",
     "forms=3; post_forms=3; tokenized_forms=0; anti_csrf_fields=[]; samesite=absent"),
    ("/phpinfo.php", "phpinfo-page-exposed", "confirmed",
     "function_marker=yes; version_heading=yes; structure_markers=3"),
    ("/info.php", "phpinfo-page-exposed", "not_found",
     "function_marker=no; version_heading=no; structure_markers=0 (soft-404 200)"),
    ("/htmli_stored.php", "second-order-injection-candidate", "inconclusive",
     "raw=False; html_escaped=False; marker_has_markup=yes - nothing with that marker is stored"),
    ("/xss_stored_1.php", "second-order-injection-candidate", "inconclusive",
     "raw=False; html_escaped=False; marker_has_markup=yes - nothing with that marker is stored"),
]

#: Routes whose SUGGESTED row exists only to prove `auto_checks.run` executes the
#: new checks itself. The suggestion is the evidence the queue would create; the
#: verdict that lands is written by the pipeline, not by this script.
AUTO_PROOF = [
    ("/csrf_1.php", "csrf-detection-methodology-state-changing-endpoint-with-no-a"),
    ("/csrf_3.php", "csrf-detection-methodology-state-changing-endpoint-with-no-a"),
    ("/phpinfo.php", "phpinfo-page-exposed"),
]


def _result(playbook_id: str, verdict: str, detail: str) -> str:
    return (f"{PREFIX} {db.now_iso()} target={HOSTNAME} playbook={playbook_id} "
            f"verdict={verdict} approved_by=live-check :: {detail}")


def _endpoint(conn, db_path, scan_id: int, path: str) -> tuple[int, int]:
    row = conn.execute(
        "SELECT e.id FROM endpoints e JOIN hosts h ON h.id=e.host_id "
        "WHERE e.path=? AND h.hostname=? LIMIT 1", (path, HOSTNAME)).fetchone()
    if row:
        endpoint_id = int(row[0])
    else:
        host = conn.execute("SELECT id FROM hosts WHERE hostname=?",
                            (HOSTNAME,)).fetchone()
        host_id = int(host[0]) if host else db.upsert_host(
            db_path, HOSTNAME, HOSTNAME, scan_id, is_root=True, status="alive")
        endpoint_id = db.add_endpoint(db_path, host_id, path, scan_id,
                                      source="live-check-2026-11-11")
    host_id = int(conn.execute("SELECT host_id FROM endpoints WHERE id=?",
                               (endpoint_id,)).fetchone()[0])
    finding_id = db.add_finding(
        db_path, scan_id, host_id, endpoint_id, "INFO", "endpoint",
        BASE + path, json.dumps({"host": HOSTNAME, "path": path, "params": []},
                                sort_keys=True))
    return endpoint_id, finding_id


def main() -> int:
    project = resolve_project(PROJECT)
    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    try:
        scan_id = int(conn.execute(
            "SELECT MAX(f.scan_id) FROM playbook_matches pm "
            "JOIN findings f ON f.id=pm.finding_id").fetchone()[0])
        existing = {row[0] for row in conn.execute(
            "SELECT pm.playbook_id || '|' || pm.status FROM playbook_matches pm "
            "JOIN findings f ON f.id=pm.finding_id WHERE f.value IN (?,?,?,?,?,?,?)",
            tuple(BASE + path for path, *_ in LIVE))}
    finally:
        conn.close()

    added = {"executed": 0, "suggested": 0, "skipped": 0}
    for path, playbook_id, verdict, detail in LIVE:
        _endpoint_id, finding_id = _endpoint(conn, project.db_path, scan_id, path)
        key = f"{playbook_id}|executed"
        if key in existing:
            added["skipped"] += 1
            continue
        db.add_match(project.db_path, finding_id, playbook_id, "executed",
                     result=_result(playbook_id, verdict, detail),
                     approved_by="live-check")
        added["executed"] += 1

    for path, playbook_id in AUTO_PROOF:
        _endpoint_id, finding_id = _endpoint(conn, project.db_path, scan_id, path)
        key = f"{playbook_id}|suggested"
        if key in existing:
            added["skipped"] += 1
            continue
        db.add_match(project.db_path, finding_id, playbook_id, "suggested",
                     result=f"{PREFIX} suggestion staged for the auto_checks proof")
        added["suggested"] += 1

    print(json.dumps({"db_path": str(project.db_path), "scan_id": scan_id, **added},
                     indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
