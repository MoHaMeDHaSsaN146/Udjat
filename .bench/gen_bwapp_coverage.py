"""Emit labs/bwapp/coverage.json from measured evidence only.

Every status comes from a row that exists. Nothing is inferred from a route
looking suspicious: a route with no parameter and no executed check is
`not_verified`, and that word is the honest answer, not a gap to paper over.

Run on Kali (the only execution host):
    python3 .bench/gen_bwapp_coverage.py
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app.scheduler import resolve_project  # noqa: E402

PROJECT = "bwapp-r4"
GROUND_TRUTH_TOTAL = 127  # bWAPP 2.2 vulnerabilities.txt / bugs.txt menu
OUT = Path("/mnt/hgfs/Udjat/labs/bwapp/coverage.json")
_VERDICT_RE = re.compile(r"verdict=([A-Za-z_]+)")
_CONFIRMED = {"confirmed", "vulnerable", "true_positive"}


def _payload(raw):
    try:
        return json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}


def _verdict(result: str) -> str:
    match = _VERDICT_RE.search(result or "")
    return match.group(1) if match else ""


def main() -> int:
    project = resolve_project(PROJECT)
    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    scan_id = conn.execute("SELECT MAX(id) FROM scans").fetchone()[0]
    endpoints = {row["path"] for row in conn.execute(
        "SELECT DISTINCT path FROM endpoints WHERE path IS NOT NULL")}

    # findings carry endpoint_id; the route lives in raw_json["path"]
    menu_routes: set[str] = set()
    params: dict[str, set[str]] = {}
    param_kind: dict[str, str] = {}
    for row in conn.execute(
            "SELECT kind, raw_json FROM findings "
            "WHERE kind IN ('endpoint','discovered_param','declared_param')"):
        payload = _payload(row["raw_json"])
        path = str(payload.get("path") or "")
        if not path:
            continue
        if row["kind"] == "endpoint":
            menu_routes.add(path)
            continue
        name = str(payload.get("param") or "")
        if name:
            params.setdefault(path, set()).add(name)
            param_kind.setdefault(path, row["kind"])

    # A check's route is the endpoint of the finding it ran against: the
    # result text names a parameter, never a path.
    # ONE verdict per (route, playbook): the newest row. A refuted verdict can
    # never outlive the re-run that replaced it — two 2026-11-09 'confirmed'
    # rows kept an `automated_finding` alive after the check was re-run and
    # returned inconclusive.
    latest: dict[tuple[str, str], dict] = {}
    # The route comes from the finding's OWN payload when it names one:
    # endpoint_inventory can point two routes at one endpoint row (measured
    # 2026-11-10: findings for /xss_href-2.php carried /xss_href-1.php's id),
    # and reading e.path there credited bug #50 with evidence that came from a
    # different file. The payload path wins; e.path is only the fallback.
    for row in conn.execute(
            "SELECT pm.id AS match_id, pm.playbook_id AS playbook_id, "
            "pm.status AS status, pm.result AS result, e.path AS path, "
            "f.raw_json AS raw_json "
            "FROM playbook_matches pm "
            "JOIN findings f ON f.id = pm.finding_id "
            "LEFT JOIN endpoints e ON e.id = f.endpoint_id "
            "WHERE pm.status IN ('executed','approved')"):
        payload_path = str(_payload(row["raw_json"]).get("path") or "")
        path = payload_path or str(row["path"] or "")
        if not path:
            continue
        key = (path, row["playbook_id"])
        previous = latest.get(key)
        if previous is not None and previous["match_id"] > row["match_id"]:
            continue
        latest[key] = {
            "match_id": row["match_id"], "playbook": row["playbook_id"],
            "status": row["status"],
            "verdict": _verdict(row["result"] or "")}
    checks: dict[str, list[dict]] = {}
    for (path, _playbook), entry in latest.items():
        checks.setdefault(path, []).append(
            {k: v for k, v in entry.items() if k != "match_id"})

    rows = []
    for path in sorted(set(endpoints) | set(params) | set(checks)):
        names = sorted(params.get(path, ()))
        found = checks.get(path, [])
        confirmed = [c for c in found
                     if c["status"] == "executed" and c["verdict"] in _CONFIRMED]
        if confirmed:
            status, reason = "automated_finding", "a check returned a confirmed verdict"
        elif found:
            status, reason = "bounded_probe", "a check ran and did not confirm"
        elif names and param_kind.get(path) == "discovered_param":
            status = "bounded_probe"
            reason = "parameter confirmed by reflection; no check executed yet"
        elif names:
            status = "suggestion_only"
            reason = "parameter declared by the page; not reflected, no check"
        else:
            status, reason = "not_verified", "route discovered, no input and no check"
        rows.append({"route": path, "params": names, "checks": found,
                     "status": status, "reason": reason,
                     "menu_declared": path in menu_routes})

    summary = {
        "scan_id": scan_id,
        "endpoints_recorded": len(endpoints),
        "menu_declared_routes": len(menu_routes),
        "routes_with_parameters": len(params),
        "parameters_recorded": sum(len(v) for v in params.values()),
        "routes_with_executed_check": sum(1 for r in rows if r["checks"]),
        "automated_finding": sum(1 for r in rows if r["status"] == "automated_finding"),
        "bounded_probe": sum(1 for r in rows if r["status"] == "bounded_probe"),
        "suggestion_only": sum(1 for r in rows if r["status"] == "suggestion_only"),
        "not_verified": sum(1 for r in rows if r["status"] == "not_verified"),
    }
    payload = {
        "target": "bWAPP 2.2 (127 entries in vulnerabilities.txt / bugs.txt menu)",
        "ground_truth_total": GROUND_TRUTH_TOTAL,
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": ("menus enumerated through the app's own POST form; parameters "
                   "confirmed by reflection or read from the page's declared "
                   "fields; a route is never marked covered without a check"),
        "summary": summary,
        "routes": rows,
        "honest_notes": [
            "not_verified is not a failure of the tool: it means no evidence was "
            "collected for that route yet",
            "declared_param rows are server-declared inputs, not "
            "reflection-confirmed ones",
            "the check counts are per finding, so one route can hold many runs",
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=1))
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
