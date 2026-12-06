"""Phase A: expand a playbook that already confirmed onto similar parameters.

Phase B: run the deduped pending suggestions (one per path/param/playbook).

Both phases go through ``auto_checks.run(only_match_id=...)`` — the same path an
Approve click uses. A phase-A row is created with the matcher's own row shape
(status ``suggested``) and is labelled in the log as an operator expansion, so
"expanded and proved" can never be confused with "the matcher suggested it".

    python3 -u .bench/run_batch2.py
"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import sys
import time
from collections import Counter

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app import auto_checks, checks, db, runtime  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

PROJECT = "PracticeB-r4"
BATCH = 20
DISK_FLOOR_GB = 3.0
EXPAND_LOG = "/mnt/hgfs/Udjat/.bench/expand_run.jsonl"
UNIQUE_LOG = "/mnt/hgfs/Udjat/.bench/unique_run.jsonl"

#: Parameter families taken from the confirmed verdicts, matched in full.
FAMILIES = {
    "open-redirect-probe": re.compile(
        r"(url|uri|link|redirect|returnurl|return|returl|next|dest|goto|continue|"
        r"callback|forward|ref)", re.I),
    "dalfox-xss-probe": re.compile(
        r"(name|q|s|search|query|title|comment|message|text|first|last|email|"
        r"param|input|data|value|content|body)", re.I),
    "sqlmap-injection-probe": re.compile(
        r"(id|title|search|q|cat|category|sort|order|name|login|user|email|"
        r"page|num|code|key|filter|select|movie|blog|author)", re.I),
}


def free_gb() -> float:
    return shutil.disk_usage("/").free / (1024 ** 3)


def _payload(raw):
    try:
        return json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}


def _state(project):
    """(params_by_route, tested_triples) from one read-only pass."""
    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    params: dict[str, set[str]] = {}
    tested = set()
    try:
        for _kind, raw in conn.execute("SELECT kind, raw_json FROM findings"):
            payload = _payload(raw)
            route = str(payload.get("path") or "")
            name = str(payload.get("param") or "")
            if route and name:
                params.setdefault(route, set()).add(name)
        for playbook, raw, path in conn.execute(
                "SELECT pm.playbook_id, f.raw_json, e.path FROM playbook_matches pm "
                "JOIN findings f ON f.id = pm.finding_id "
                "LEFT JOIN endpoints e ON e.id = f.endpoint_id"):
            payload = _payload(raw)
            tested.add((str(payload.get("path") or path or ""),
                        str(payload.get("param") or ""), playbook))
    finally:
        conn.close()
    return params, tested


def _finding_for(project, route: str, param: str):
    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    try:
        for fid, raw in conn.execute("SELECT id, raw_json FROM findings"):
            payload = _payload(raw)
            if (str(payload.get("path") or "") == route
                    and str(payload.get("param") or "") == param):
                return int(fid)
    finally:
        conn.close()
    return None


def expansion_candidates(project) -> list[dict]:
    params, tested = _state(project)
    out = []
    for playbook, pattern in FAMILIES.items():
        for route, names in params.items():
            for name in sorted(names):
                if not pattern.fullmatch(name):
                    continue
                if (route, name, playbook) in tested:
                    continue
                out.append({"route": route, "param": name, "playbook": playbook})
    return out


def _run_one(project, match_id: int, approved_by: str):
    match = db.get_match(project.db_path, match_id) or {}
    scan_id = int(match.get("scan_id") or 0)
    results = auto_checks.run(project, scan_id, approved_by=approved_by,
                              all_matches=True, max_runs=1, only_match_id=match_id)
    if results:
        return str(results[0]["verdict"]), results[0].get("summary") or ""
    playbook = str(match.get("playbook_id") or "")
    if not checks.is_automated(playbook):
        return "no_automated_check", ""
    return "no_result", ""


def main() -> int:
    project = resolve_project(PROJECT)
    candidates = expansion_candidates(project)
    print("phase_a_candidates", len(candidates), flush=True)
    by_playbook = Counter(c["playbook"] for c in candidates)
    print("phase_a_by_playbook", dict(by_playbook), flush=True)

    allow = sorted({c["playbook"] for c in candidates} |
                   {str(r["playbook_id"]) for r in db.list_matches(project.db_path, "suggested")})
    auto_checks.save(project, allow)
    db.set_meta(project.db_path, "auto_checks_all", "1")

    start = time.time()
    counts: Counter = Counter()
    expanded: list[dict] = []
    log = open(EXPAND_LOG, "a", encoding="utf-8")
    with runtime.run_context(project):
        for index, candidate in enumerate(candidates, 1):
            finding_id = _finding_for(project, candidate["route"], candidate["param"])
            if finding_id is None:
                counts["no_finding_row"] += 1
                continue
            mid = db.add_match(project.db_path, finding_id, candidate["playbook"],
                               "suggested")
            verdict, summary = _run_one(project, int(mid), "operator-expansion-2026-11-10")
            counts[verdict] += 1
            record = {**candidate, "match_id": int(mid), "verdict": verdict,
                      "summary": summary[:200]}
            expanded.append(record)
            log.write(json.dumps(record) + "\n")
            log.flush()
            if index % BATCH == 0 or index == len(candidates):
                elapsed = time.time() - start
                print(f"PHASE_A {index}/{len(candidates)} counts={dict(sorted(counts.items()))} "
                      f"disk_free={free_gb():.2f}G elapsed={elapsed / 60:.1f}m", flush=True)
                if free_gb() < DISK_FLOOR_GB:
                    print("STOP phase A: disk floor", flush=True)
                    break
    log.close()
    print("PHASE_A_DONE " + json.dumps(dict(sorted(counts.items()))), flush=True)

    # Phase B — one run per (route, param, playbook) among the pending suggestions.
    pending = db.list_matches(project.db_path, "suggested")
    unique: dict[tuple[str, str, str], dict] = {}
    for row in pending:
        mid = int(row["match_id"])
        match = db.get_match(project.db_path, mid) or {}
        payload = _payload(match.get("raw_json"))
        key = (str(payload.get("path") or ""), str(payload.get("param") or ""),
               str(row.get("playbook_id") or ""))
        if key not in unique or mid > unique[key]["match_id"]:
            unique[key] = {"match_id": mid, "playbook": key[2], "scan_id": row.get("scan_id")}
    planned = sorted(unique.values(), key=lambda item: item["match_id"])
    print(f"phase_b_unique={len(planned)} pending_before={len(pending)}", flush=True)

    counts_b: Counter = Counter()
    log = open(UNIQUE_LOG, "a", encoding="utf-8")
    start = time.time()
    with runtime.run_context(project):
        for index, item in enumerate(planned, 1):
            verdict, summary = _run_one(project, int(item["match_id"]),
                                        "operator-unique-2026-11-10")
            counts_b[verdict] += 1
            log.write(json.dumps({"match_id": item["match_id"],
                                  "playbook": item["playbook"],
                                  "verdict": verdict, "summary": summary[:200]}) + "\n")
            log.flush()
            if index % BATCH == 0 or index == len(planned):
                elapsed = time.time() - start
                print(f"PHASE_B {index}/{len(planned)} "
                      f"counts={dict(sorted(counts_b.items()))} "
                      f"disk_free={free_gb():.2f}G elapsed={elapsed / 60:.1f}m", flush=True)
                if free_gb() < DISK_FLOOR_GB:
                    print("STOP phase B: disk floor", flush=True)
                    break
    log.close()
    print("FINISHED " + json.dumps({"phase_a": dict(counts),
                                    "phase_b": dict(counts_b)}, sort_keys=True), flush=True)
    print(f"still_pending={len(db.list_matches(project.db_path, 'suggested'))}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
