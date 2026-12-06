"""Emit labs/PracticeB/coverage.json from measured evidence only.

Every status comes from a row that exists. Nothing is inferred from a route
looking suspicious: a route with no parameter and no executed check is
`not_verified`, and that word is the honest answer, not a gap to paper over.

Run on Kali (the only execution host):
    python3 .bench/gen_PracticeB_coverage.py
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

PROJECT = "PracticeB-r4"
BUGS = Path("/mnt/hgfs/Udjat/labs/PracticeB/bugs.txt")
OUT = Path("/mnt/hgfs/Udjat/labs/PracticeB/coverage.json")

# The target's own menu file is the only source of ground truth. It used to be
# a hand-typed `GROUND_TRUTH_TOTAL = 127` while bugs.txt parses to 130 rows: the
# parser dropped the three scripts that carry an inline default
# (`xss_eval.php?date=Date()`, `directory_traversal_1.php?page=message.txt`,
# `directory_traversal_2.php?directory=documents`), so the two numbers drifted.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_PracticeB_bug_status import parse_bugs  # noqa: E402

_BUGS = parse_bugs(BUGS.read_text(encoding="utf-8"))
#: Menu rows: one per bug entry. A script listed under two categories (Drupal
#: SQLi under A1 and A9, Heartbleed under A6 and A9, ...) is two rows.
GROUND_TRUTH_TOTAL = len(_BUGS)
#: Distinct pages those rows point at (127: six scripts appear twice). Kept
#: beside the row count so nobody re-derives either number by hand.
GROUND_TRUTH_ROUTES = len({row[2] for row in _BUGS})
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


def _param(payload: dict, value: str = "") -> str:
    """The input a verdict belongs to; "" when the run names none.

    A route can carry several inputs and a check on one says nothing about
    another: measured 2026-11-10, sqlmap confirmed `title` on /sqli_1.php
    (match 373) and a later run on the empty `login` field capped out at 300s
    (match 543). Keying only on (path, playbook) let the capped run erase the
    confirmation, so the route lost its only `automated_finding`.
    """
    name = str(payload.get("param") or "").strip()
    if name:
        return name
    value = str(value or "")
    if " ? " in value:
        return value.split(" ? ", 1)[1].strip()
    return ""


_POSITIVE = ("is injectable", "appears to be an injectable", "injection point", "[poc][v]")
_POC_OWNER_RE = re.compile(r"the verdict belongs to (\S+)")


def _confirmed_stands(entry: dict, project_dir) -> bool:
    """A stored `confirmed` may outlive a later cap only if its own log agrees.

    Three 2026-11-09 rows claim `confirmed` for /login.php while the sqlmap log
    they point at says "might not be injectable": the old single-stage check
    confirmed on a heuristic. Preserving those on the strength of the word
    `confirmed` alone would re-import a false positive, so the raw log decides.
    An in-house check has no tool log — its result text carries the response.
    """
    pointer = re.search(r"tool_logs/([\w.\-]+)", entry.get("result") or "")
    if not pointer:
        return True
    path = Path(project_dir) / "tool_logs" / pointer.group(1)
    if not path.exists():
        return False
    text = path.read_text(errors="replace").lower()
    return any(marker in text for marker in _POSITIVE)


def _standing(entries: list[dict], project_dir=None) -> dict:
    """The verdict that stands for one input.

    A clean negative re-run refutes a confirmation; a timeout, a budget cap or
    a heuristic-only pass does not — those are absences of evidence, not
    evidence of absence. Measured 2026-11-10: match 373 confirmed sqlmap's
    `title` on /sqli_1.php (47 requests, four techniques) and match 543 reran
    the same input and only hit the 300s cap; letting the cap win silently
    deleted the one real finding inside the 130-row ground truth.
    """
    entries = sorted(entries, key=lambda entry: entry["match_id"])
    newest = entries[-1]
    if newest["verdict"] in _CONFIRMED:
        return newest
    confirmed = [entry for entry in entries
                 if entry["status"] == "executed" and entry["verdict"] in _CONFIRMED]
    if confirmed and newest["verdict"] != "not_found":
        for entry in reversed(confirmed):
            if project_dir is None or _confirmed_stands(entry, project_dir):
                return entry
    return newest


def _route_from_result(result: str, default: str) -> str:
    """The route a check's own result says the verdict belongs to.

    dalfox can follow a form/redirect and fire its POC on another page; the
    result then ends with `the verdict belongs to /hpp-2.php` and crediting the
    requested route would hand bug #47 the evidence of bug #48 (measured
    2026-11-10). No such token means the requested route stays the answer.
    """
    match = _POC_OWNER_RE.search(result or "")
    return match.group(1) if match else default


def _fold_latest(rows, project_dir=None) -> dict[tuple[str, str, str], dict]:
    """Standing executed/approved verdict per (path, param, playbook)."""
    grouped: dict[tuple[str, str, str], list[dict]] = {}
    for row in rows:
        payload = _payload(row["raw_json"])
        path = str(payload.get("path") or row["path"] or "")
        if not path:
            continue
        path = _route_from_result(row["result"], path)
        param = _param(payload, row["value"])
        grouped.setdefault((path, param, row["playbook_id"]), []).append({
            "match_id": row["match_id"], "playbook": row["playbook_id"],
            "param": param, "status": row["status"],
            "result": row["result"] or "",
            "verdict": _verdict(row["result"] or "")})
    return {key: _standing(entries, project_dir) for key, entries in grouped.items()}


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
    # The route comes from the finding's OWN payload when it names one:
    # endpoint_inventory can point two routes at one endpoint row (measured
    # 2026-11-10: findings for /xss_href-2.php carried /xss_href-1.php's id),
    # and reading e.path there credited bug #50 with evidence that came from a
    # different file. The payload path wins; e.path is only the fallback.
    latest = _fold_latest(conn.execute(
        "SELECT pm.id AS match_id, pm.playbook_id AS playbook_id, "
        "pm.status AS status, pm.result AS result, e.path AS path, "
        "f.raw_json AS raw_json, f.value AS value "
        "FROM playbook_matches pm "
        "JOIN findings f ON f.id = pm.finding_id "
        "LEFT JOIN endpoints e ON e.id = f.endpoint_id "
        "WHERE pm.status IN ('executed','approved')").fetchall(), project.project_dir)
    checks: dict[str, list[dict]] = {}
    for (path, _param, _playbook), entry in latest.items():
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
        "target": "PracticeB 2.2 (bugs.txt menu, the target's own list)",
        "ground_truth_total": GROUND_TRUTH_TOTAL,
        "ground_truth_routes": GROUND_TRUTH_ROUTES,
        "ground_truth_source": str(BUGS.relative_to("/mnt/hgfs/Udjat")),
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
