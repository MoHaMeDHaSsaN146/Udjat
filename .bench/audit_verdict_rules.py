"""Audit the three verdict rules: what changed, why, and the raw log line.

OLD rule (before 2026-11-10): one standing verdict per (path, playbook), newest
row wins, no log check. NEW rules: key on (path, param, playbook); a later
suggestion never displaces an executed verdict; a cap cannot erase a confirmed
verdict whose own log agrees, while a confirmed whose log says "might not be
injectable" does not survive.

Run on Kali (the only execution host):
    python3 .bench/audit_verdict_rules.py
"""
from __future__ import annotations

import importlib.util
import json
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app.scheduler import resolve_project  # noqa: E402

ROOT = Path("/mnt/hgfs/Udjat")
PROJECT = "PracticeB-r4"
COVER = ROOT / "labs/PracticeB/coverage.json"
_VERDICT_RE = re.compile(r"verdict=([A-Za-z_]+)")
_POSITIVE = ("is injectable", "appears to be an injectable", "injection point", "[poc][v]")
_CAP_RE = re.compile(r"cap|timeout|timed out", re.I)


def _load_generator():
    spec = importlib.util.spec_from_file_location(
        "PracticeB_cov_audit", ROOT / ".bench/gen_PracticeB_coverage.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _payload(raw):
    try:
        return json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}


def _log_line(result: str, project_dir) -> str:
    pointer = re.search(r"tool_logs/([\w.\-]+)", result or "")
    if not pointer:
        return "(in-house check: no tool log; result text carries the response)"
    path = Path(project_dir) / "tool_logs" / pointer.group(1)
    if not path.exists():
        return f"(log missing: {pointer.group(1)})"
    lines = path.read_text(errors="replace").splitlines()
    for line in lines:
        low = line.lower()
        if any(marker in low for marker in _POSITIVE) or "might not be injectable" in low:
            return line.strip()[:120]
    for line in lines:
        if _CAP_RE.search(line):
            return line.strip()[:120]
    return (lines[-1].strip()[:120] if lines else "(empty log)")


def _run_match_ids() -> set[int]:
    """Matches produced by the pending run, so the rule diff stays about rules.

    Once the run has written its own verdicts, both accountings agree on those
    rows (the new row is the newest under either key), which hides the change
    the rules were made for. Excluding them shows the state at the moment the
    rules changed; the run's own findings are reported separately.
    """
    path = ROOT / ".bench/pending_run.jsonl"
    if not path.exists():
        return set()
    ids = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            ids.add(int(json.loads(line)["match_id"]))
        except (TypeError, ValueError, KeyError):
            continue
    return ids


def main() -> int:
    module = _load_generator()
    project = resolve_project(PROJECT)
    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    run_ids = _run_match_ids() if "--before-run" in sys.argv else set()
    print(f"excluded_run_rows={len(run_ids)}")
    rows = conn.execute(
        "SELECT pm.id AS match_id, pm.playbook_id AS playbook_id, pm.status AS status, "
        "pm.result AS result, e.path AS path, f.raw_json AS raw_json, f.value AS value "
        "FROM playbook_matches pm JOIN findings f ON f.id = pm.finding_id "
        "LEFT JOIN endpoints e ON e.id = f.endpoint_id "
        "WHERE pm.status IN ('executed','approved') ORDER BY pm.id").fetchall()
    rows = [row for row in rows if row["match_id"] not in run_ids]

    # OLD accounting, reproduced exactly.
    old: dict[tuple[str, str], tuple[int, str]] = {}
    for row in rows:
        payload = _payload(row["raw_json"])
        path = str(payload.get("path") or row["path"] or "")
        if not path:
            continue
        key = (path, row["playbook_id"])
        verdict = (_VERDICT_RE.search(row["result"] or "").group(1)
                   if _VERDICT_RE.search(row["result"] or "") else "")
        if key not in old or row["match_id"] > old[key][0]:
            old[key] = (row["match_id"], verdict)

    new = module._fold_latest(rows, project.project_dir)
    old_routes: dict[str, set[str]] = {}
    for (path, _playbook), (_mid, verdict) in old.items():
        old_routes.setdefault(path, set()).add(verdict)
    new_routes: dict[str, set[str]] = {}
    for (path, _param, _playbook), entry in new.items():
        new_routes.setdefault(path, set()).add(entry["verdict"])

    print("=== changed routes")
    changed = 0
    for path in sorted(set(old_routes) | set(new_routes)):
        before = old_routes.get(path, set())
        after = new_routes.get(path, set())
        if before == after:
            continue
        changed += 1
        reason = []
        if "confirmed" in after and "confirmed" not in before:
            reason.append("confirmed restored (cap / other input cannot refute a log-backed row)")
        if "confirmed" in before and "confirmed" not in after:
            reason.append("stored confirmed lost (own log does not support it)")
        if any(v == "inconclusive" for v in after - before):
            reason.append("inconclusive now kept separate instead of hidden")
        entries = [(param, playbook, entry)
                   for (route, param, playbook), entry in sorted(new.items()) if route == path]
        print(f"{path}\tbefore={sorted(before)}\tafter={sorted(after)}\t{'; '.join(reason)}")
        for param, playbook, entry in entries:
            print(f"    param={param or '-'} playbook={playbook} "
                  f"verdict={entry['verdict']} match={entry['match_id']}")
            print(f"    log: {_log_line(entry['result'], project.project_dir)}")
    print(f"CHANGED_ROUTES {changed}")

    print("=== verdict split (new rules)")
    data = json.loads(COVER.read_text(encoding="utf-8"))
    buckets = {"confirmed": 0, "clean_not_found": 0, "inconclusive_or_cap": 0,
               "never_probed": 0}
    for row in data["routes"]:
        verdicts = {entry["verdict"] for entry in row["checks"]
                    if entry.get("verdict")}
        if "confirmed" in verdicts:
            buckets["confirmed"] += 1
        elif "not_found" in verdicts and verdicts <= {"not_found"}:
            buckets["clean_not_found"] += 1
        elif verdicts:
            buckets["inconclusive_or_cap"] += 1
        else:
            buckets["never_probed"] += 1
    print(json.dumps(buckets, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
