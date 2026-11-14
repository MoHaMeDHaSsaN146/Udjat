"""A/B the `hdr:location` demotion on stored findings (matcher only, no rescan).

The change is one constant: `_NON_DECIDING_TOKENS` gains `hdr:location`. Flipping
it back inside the same process measures exactly that change on the same
findings, same library, same priors — no crawl variance in the comparison.

Bridges are not part of this measurement (they write rows before/independently
of match_all), so the delta reported here is the matcher-only delta.

Usage:
  measure_gate_delta.py gj-r8-a3 gj-r8-a4 t815-p0-low t815-p0-medium
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from app import db as dbmod  # noqa: E402
from app import playbook_engine as pe  # noqa: E402

DIRS = [REPO / "playbooks", REPO / "playbooks_drafts"]
OLD = frozenset({"status"})          # pre-fix: location may decide
NEW = pe._NON_DECIDING_TOKENS


def score_project(name: str, pbs) -> tuple[set[tuple[str, str]], dict]:
    db = REPO / "projects" / name / "project.db"
    import sqlite3
    conn = sqlite3.connect(db)
    scan_id = conn.execute("select max(id) from scans").fetchone()[0]
    conn.close()
    findings = dbmod.get_scan_findings(db, scan_id)
    tech_map = pe.service_tech_map(db, findings)
    try:
        stats = dbmod.get_all_playbook_stats(db)
        forced = dbmod.approved_playbook_kinds(db)
    except (OSError, ValueError):
        stats, forced = {}, set()
    boosts = {h: pe.exploit_ordering_boost(name, n) for h, n in tech_map.items()
              if not h.startswith("service:") and n}
    sugs = pe.match_all(pbs, findings, tech_map, stats, boosts=boosts, forced=forced)
    by_id = {f["id"]: f for f in findings}
    pairs = {(s.playbook_id, by_id.get(s.finding_id, {}).get("endpoint_path") or "")
             for s in sugs}
    scores = {(s.playbook_id, by_id.get(s.finding_id, {}).get("endpoint_path") or ""):
              round(s.score, 4) for s in sugs}
    return pairs, scores


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("projects", nargs="+")
    a = ap.parse_args()
    pbs = []
    for d in DIRS:
        if d.exists():
            pbs.extend(pe.load_playbooks(d))
    print(f"library={len(pbs)}  gate: NEW={sorted(NEW)}  OLD={sorted(OLD)}\n")
    for name in a.projects:
        pe._NON_DECIDING_TOKENS = OLD
        old_pairs, old_scores = score_project(name, pbs)
        pe._NON_DECIDING_TOKENS = NEW
        new_pairs, new_scores = score_project(name, pbs)
        added = sorted(new_pairs - old_pairs)
        removed = sorted(old_pairs - new_pairs)
        print(f"== {name}: old={len(old_pairs)} new={len(new_pairs)} "
              f"+{len(added)} / -{len(removed)}")
        for pb, path in removed:
            print(f"   - {pb:<52} {path}  (old score {old_scores.get((pb, path))})")
        for pb, path in added:
            print(f"   + {pb:<52} {path}  (new score {new_scores.get((pb, path))})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
