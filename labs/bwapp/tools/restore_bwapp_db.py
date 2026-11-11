"""Rebuild bwapp-r4 project rows from the measured records that survived.

The 2026-11-11 Kali re-home delivered `projects/bwapp-r4/project.db` empty
(4096 bytes, no tables). No database backup exists anywhere: `.bench/bwapp.zip`
is the bWAPP application source, `runs/*/run.log` carries only auto_checks
lines, `tool_logs/` holds tool output not verdicts, and git does not track
`projects/`.

What did survive is the measurement itself:

* `labs/bwapp/coverage.json` — every route with the checks that ran, each one's
  verdict and its full result text;
* `labs/bwapp/LIVE_CHECKS_2026-11-11.md` — the three CSRF confirmations, the
  phpinfo confirmation and the two inconclusive second-order reads.

This script restores rows from that evidence, and only from it. Every match is
written as an `executed` row whose result text is the recorded one, prefixed
with `[restored:...]`, so a restored verdict can never be mistaken for a run
made after the restore. Nothing is invented: a route with no recorded check gets
no check row.

Run on Kali:
    python3 .bench/restore_bwapp_db.py
"""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app import db  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

PROJECT = "bwapp-r4"
ROOT = Path("/mnt/hgfs/Udjat")
COVER = ROOT / "labs/bwapp/coverage.json"
HOSTNAME = "127.0.0.1"
BASE = "http://127.0.0.1:8081"

#: Measured on 2026-11-11 through app.checks under runtime.run_context, with the
#: stored login session. Copied verbatim from the evidence table so the restored
#: row and the lab document cannot drift apart.
LIVE_2026_11_11 = [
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


def _result(prefix: str, playbook_id: str, verdict: str, detail: str) -> str:
    from app.db import now_iso

    return (f"[{prefix}] {now_iso()} target={HOSTNAME} playbook={playbook_id} "
            f"verdict={verdict} approved_by=restored :: {detail}")


def main() -> int:
    project = resolve_project(PROJECT)
    db.init_project_db(project.db_path)
    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    try:
        existing = conn.execute("SELECT COUNT(*) FROM playbook_matches").fetchone()[0]
    finally:
        conn.close()
    if existing:
        print(json.dumps({"skipped": True,
                          "reason": f"{existing} matches already present; refusing to duplicate"}))
        return 0

    scan_id = db.create_scan(project.db_path)
    host_id = db.upsert_host(project.db_path, HOSTNAME, HOSTNAME, scan_id,
                             is_root=True, status="alive")

    coverage = json.loads(COVER.read_text(encoding="utf-8"))
    routes: dict[str, dict] = {}
    stats = {"routes": 0, "checks": 0, "params": 0, "live": 0}

    def endpoint_for(path: str) -> int:
        route = routes.setdefault(path, {})
        if "endpoint_id" not in route:
            route["endpoint_id"] = db.add_endpoint(
                project.db_path, host_id, path, scan_id, source="restored")
            route["params"] = set()
        return route["endpoint_id"]

    def finding_for(path: str, kind: str, value: str, payload: dict) -> tuple[int, int]:
        endpoint_id = endpoint_for(path)
        finding_id = db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id, "INFO", kind,
            value, json.dumps(payload, sort_keys=True))
        return endpoint_id, finding_id

    for row in coverage["routes"]:
        path = str(row.get("route") or "")
        if not path:
            continue
        endpoint_id, finding_id = finding_for(
            path, "endpoint", BASE + path,
            {"host": HOSTNAME, "path": path, "params": row.get("params") or []})
        stats["routes"] += 1
        for name in row.get("params") or []:
            finding_for(path, "declared_param", f"param: {name}",
                        {"host": HOSTNAME, "path": path, "param": name})
            stats["params"] += 1
        for check in row.get("checks") or []:
            playbook_id = str(check.get("playbook") or "")
            if not playbook_id:
                continue
            verdict = str(check.get("verdict") or "")
            result = str(check.get("result") or "").strip()
            if not result:
                result = _result("restored:coverage.json", playbook_id, verdict, "")
            else:
                result = "[restored:coverage.json] " + result
            db.add_match(project.db_path, finding_id, playbook_id, "executed",
                         result=result, approved_by="restored")
            stats["checks"] += 1

    for path, playbook_id, verdict, detail in LIVE_2026_11_11:
        _endpoint_id, finding_id = finding_for(
            path, "endpoint", BASE + path, {"host": HOSTNAME, "path": path, "params": []})
        db.add_match(project.db_path, finding_id, playbook_id, "executed",
                     result=_result("measured:2026-11-11", playbook_id, verdict, detail),
                     approved_by="restored")
        stats["live"] += 1

    db.finish_scan(project.db_path, scan_id, "done")
    print(json.dumps({"scan_id": scan_id, "host_id": host_id, **stats}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
