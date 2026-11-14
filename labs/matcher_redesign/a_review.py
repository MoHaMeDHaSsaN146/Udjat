"""Raw A-outcome evidence dump for the Hard Rule 8 re-review.

Prints, for every A candidate: the original finding row, its mapping into the
fresh scan, the fresh finding's raw_json, and every suggestion with its score,
matched tokens and reason. Read-only.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

spec = importlib.util.spec_from_file_location("cand", Path(__file__).with_name("candidates.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

OLD = ROOT / "projects" / c.PROJECT / "project.db"
NEW = ROOT / "projects" / "matcher-relab-20261022-post-fix" / "project.db"


def main() -> int:
    old = {int(f["id"]): f for f in db.get_scan_findings(OLD, 1)}
    fresh = db.get_scan_findings(NEW, 1)
    by_value, by_path = {}, {}
    for f in fresh:
        by_value.setdefault(str(f.get("value") or ""), []).append(f)
        by_path.setdefault(str(f.get("endpoint_path") or "").lower().rstrip("/"),
                           []).append(f)
    tech = pe.service_tech_map(NEW, fresh)
    sugg = pe.match_all(pe.load_playbooks(), fresh, tech)
    by_fid: dict[int, list] = {}
    for s in sugg:
        by_fid.setdefault(int(s.finding_id), []).append(s)

    for num, label, outcome, fids, expected in c.CANDIDATES:
        if outcome != "A":
            continue
        print("=" * 78)
        print(f"ROW {num} {label}  expected={expected}")
        targets = {}
        for fid in fids:
            f = old[fid]
            print(f"original #{fid} kind={f.get('kind')} value={f.get('value')!r} "
                  f"path={f.get('endpoint_path')!r}")
            print(f"  raw_json={f.get('raw_json')}")
            mapped = (by_value.get(str(f.get("value") or ""))
                      or by_path.get(str(f.get("endpoint_path") or "").lower().rstrip("/"))
                      or [])
            for n in mapped:
                targets[int(n["id"])] = n
        if not targets:
            print("  MAPPED: none")
        for nid, n in sorted(targets.items()):
            print(f"fresh #{nid} kind={n.get('kind')} value={n.get('value')!r} "
                  f"path={n.get('endpoint_path')!r}")
            print(f"  raw_json={n.get('raw_json')}")
            rows = by_fid.get(nid, [])
            if not rows:
                print("  SUGGESTIONS: none")
            for s in sorted(rows, key=lambda x: -x.score):
                hit = " <-- EXPECTED" if s.playbook_id in expected else ""
                print(f"  SUGGEST {s.playbook_id} score={s.score:.4f}{hit}")
                print(f"    matched={s.matched}")
                print(f"    reason={s.reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
