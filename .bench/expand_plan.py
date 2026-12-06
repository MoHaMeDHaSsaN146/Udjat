"""Read-only plan for the next batch: dedupe, classify, expand.

1. Dedupe the pending suggestions by (path, param, playbook), keeping the newest.
2. Classify the 48 no_automated_check rows by the target's own bug category.
3. List routes whose parameter looks like the family that already produced a
   confirmed verdict but that never ran that playbook.

Nothing is written and no request is sent.

    python3 .bench/expand_plan.py
"""
from __future__ import annotations

import importlib.util
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, "/mnt/hgfs/Udjat")

from app import db  # noqa: E402
from app.scheduler import resolve_project  # noqa: E402

ROOT = Path("/mnt/hgfs/Udjat")
PROJECT = "PracticeB-r4"

#: Parameter families, derived from the confirmed verdicts, not from PracticeB.
FAMILIES = {
    "open-redirect-probe": re.compile(
        r"(url|uri|link|redirect|return|returl|next|dest|target|goto|continue|"
        r"callback|forward|out|ref)", re.I),
    "dalfox-xss-probe": re.compile(
        r"(name|q|s|search|query|title|comment|message|text|first|last|email|"
        r"user|param|input|data|value|content|body)", re.I),
    "sqlmap-injection-probe": re.compile(
        r"(id|title|search|q|cat|category|sort|order|name|login|user|email|"
        r"page|num|code|key|filter|select|movie|blog|author)", re.I),
}


def _load_status():
    spec = importlib.util.spec_from_file_location(
        "bugs", ROOT / ".bench/gen_PracticeB_bug_status.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    bugs = _load_status()
    project = resolve_project(PROJECT)
    conn = sqlite3.connect(f"file:{project.db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    rows = db.list_matches(project.db_path, "suggested")
    grouped: dict[tuple[str, str, str], dict] = {}
    for row in rows:
        mid = int(row["match_id"])
        match = db.get_match(project.db_path, mid) or {}
        try:
            payload = json.loads(match.get("raw_json") or "{}")
        except (TypeError, ValueError):
            payload = {}
        route = str(payload.get("path") or match.get("endpoint_path") or "")
        key = (route, str(payload.get("param") or ""), str(row["playbook_id"]))
        if key not in grouped or mid > int(grouped[key]["match_id"]):
            grouped[key] = {"match_id": mid, "playbook": key[2], "scan_id": row["scan_id"]}
    print("pending_total", len(rows))
    print("unique_keys", len(grouped))
    print("unique_by_playbook", dict(Counter(v["playbook"] for v in grouped.values()).most_common()))

    bug_rows = bugs.parse_bugs((ROOT / "labs/PracticeB/bugs.txt").read_text(encoding="utf-8"))
    category = {}
    for cat, label, script in bug_rows:
        category.setdefault("/" + script, (cat, label))

    run_rows = [json.loads(line) for line in
                (ROOT / ".bench/pending_run.jsonl").read_text(encoding="utf-8").splitlines()]
    no_auto = [r for r in run_rows if r["verdict"] in {"no_result", "no_automated_check"}]
    print("no_automated_total", len(no_auto))
    by_playbook = Counter(r["playbook"] for r in no_auto)
    print("no_automated_by_playbook", dict(by_playbook))
    by_bug = Counter()
    for item in no_auto:
        match = db.get_match(project.db_path, int(item["match_id"])) or {}
        try:
            payload = json.loads(match.get("raw_json") or "{}")
        except (TypeError, ValueError):
            payload = {}
        route = str(payload.get("path") or "")
        cat, label = category.get(route, ("(not in bugs.txt)", route))
        by_bug[cat] += 1
    print("no_automated_by_bug_category", dict(by_bug.most_common()))

    # Expansion: parameters that belong to a confirmed family but never ran it.
    tested: dict[tuple[str, str, str], str] = {}
    for row in conn.execute(
            "SELECT pm.playbook_id, pm.status, pm.result, f.raw_json, e.path "
            "FROM playbook_matches pm JOIN findings f ON f.id=pm.finding_id "
            "LEFT JOIN endpoints e ON e.id=f.endpoint_id"):
        try:
            payload = json.loads(row["raw_json"] or "{}")
        except (TypeError, ValueError):
            payload = {}
        route = str(payload.get("path") or row["path"] or "")
        tested[(route, str(payload.get("param") or ""), row["playbook_id"])] = row["status"]
    params: dict[str, set[str]] = defaultdict(set)
    for row in conn.execute(
            "SELECT kind, raw_json FROM findings "
            "WHERE kind IN ('discovered_param','declared_param','endpoint')"):
        try:
            payload = json.loads(row["raw_json"] or "{}")
        except (TypeError, ValueError):
            payload = {}
        route = str(payload.get("path") or "")
        name = str(payload.get("param") or "")
        if route and name:
            params[route].add(name)
    candidates = []
    for playbook, pattern in FAMILIES.items():
        for route, names in params.items():
            for name in names:
                # Full match only: a prefix rule let `secret` and
                # `security_level` fall into the XSS family through `s`.
                if not pattern.fullmatch(name):
                    continue
                key = (route, name, playbook)
                if key in tested:
                    continue
                candidates.append({"route": route, "param": name, "playbook": playbook})
    print("expansion_candidates_total", len(candidates))
    print("expansion_by_playbook", dict(Counter(c["playbook"] for c in candidates)))
    for playbook in FAMILIES:
        sample = [c for c in candidates if c["playbook"] == playbook][:8]
        print(f"  {playbook}:", [(c["route"], c["param"]) for c in sample])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
