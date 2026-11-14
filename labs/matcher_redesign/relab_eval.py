"""Evaluate the 33 pilot candidates on a FRESH lab scan.

The committed `candidates.py` ground truth stores finding ids from the original
`multi-vuln-pilot-20261022` scan. A fresh scan gets new ids, so this harness
maps each candidate by its original value/endpoint_path and then runs the real
`match_all` on the new scan.

Usage:
    python labs/matcher_redesign/relab_eval.py [project_name]

Default project: matcher-relab-20261022 (lab at 192.168.1.2:80, scan 1).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))

from app import db, playbook_engine as pe  # noqa: E402
from candidates import CANDIDATES, PROJECT as OLD_PROJECT  # noqa: E402

NEW_PROJECT = sys.argv[1] if len(sys.argv) > 1 else "matcher-relab-20261022"


def load(db_path):
    return {int(f["id"]): f for f in db.get_scan_findings(db_path, 1)}


def main():
    old = load(ROOT / "projects" / OLD_PROJECT / "project.db")
    new = load(ROOT / "projects" / NEW_PROJECT / "project.db")
    by_value, by_path = {}, {}
    for f in new.values():
        by_value.setdefault(str(f.get("value") or ""), []).append(f)
        path = str(f.get("endpoint_path") or "").lower().rstrip("/")
        if path:
            by_path.setdefault(path, []).append(f)

    tech = pe.service_tech_map(ROOT / "projects" / NEW_PROJECT / "project.db",
                               list(new.values()))
    suggestions = pe.match_all(pe.load_playbooks(), list(new.values()), tech)
    by_fid = {}
    for s in suggestions:
        by_fid.setdefault(int(s.finding_id), []).append(s)

    mapped, totals = set(), {}
    print(f"{'#':>2} {'candidate':<20} {'out':<4} {'mapped':>6}  result")
    for num, label, outcome, fids, expected in CANDIDATES:
        if not fids:
            continue
        targets = {}
        for fid in fids:
            of = old[fid]
            value = str(of.get("value") or "")
            path = str(of.get("endpoint_path") or "").lower().rstrip("/")
            for f in by_value.get(value) or by_path.get(path) or []:
                targets[int(f["id"])] = f
        mapped.update(targets)
        hits = []
        for fid in targets:
            for s in by_fid.get(fid, []):
                if s.playbook_id in expected:
                    hits.append((fid, s.playbook_id, round(s.score, 2)))
        totals.setdefault(outcome, [0, 0])
        totals[outcome][1] += 1
        totals[outcome][0] += bool(hits)
        print(f"{num:>2} {label:<20} {outcome:<4} {len(targets):>6}  "
              f"{'OK ' + str(hits[:2]) if hits else '--'}")

    print("\nrecovered:", {k: f"{v[0]}/{v[1]}" for k, v in sorted(totals.items())})
    print(f"findings={len(new)} suggestions={len(suggestions)} "
          f"mapped_to_candidates={len(mapped)}")

    print("\nnon-candidate findings with suggestions:")
    for fid in sorted(new):
        if fid in mapped or not by_fid.get(fid):
            continue
        f = new[fid]
        top = sorted(by_fid[fid], key=lambda s: -s.score)[:3]
        print(f"  #{fid} {str(f.get('value'))[:50]:<52} "
              + ", ".join(f"{s.playbook_id[:34]}:{s.score:.2f}" for s in top))


if __name__ == "__main__":
    main()
