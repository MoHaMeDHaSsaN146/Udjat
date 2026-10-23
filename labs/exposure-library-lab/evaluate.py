"""Measure matcher recall/precision on the exposure-library lab.

Reads the persisted scan findings and runs the real ``match_all`` path (the
same one the scanner uses), so the numbers are current scores rather than the
stored suggestion text. Compares each planted route with the suggestions.

Usage:
    python labs/exposure-library-lab/evaluate.py [project] [scan_id]
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

# Load the ground truth by file path: adding the lab directory to sys.path
# would make this lab's app.py shadow the `app` package.
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "exposure_ground_truth", Path(__file__).with_name("ground_truth.py"))
_gt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gt)
EXPECTED, NEGATIVE, PROJECT = _gt.EXPECTED, _gt.NEGATIVE, _gt.PROJECT

PROJECT = sys.argv[1] if len(sys.argv) > 1 else PROJECT
SCAN = int(sys.argv[2]) if len(sys.argv) > 2 else 1


def norm(path: str) -> str:
    path = (path or "").strip().lower()
    if len(path) > 1:
        path = path.rstrip("/")
    return path


def main() -> int:
    db_path = ROOT / "projects" / PROJECT / "project.db"
    findings = db.get_scan_findings(db_path, SCAN)
    tech = pe.service_tech_map(db_path, findings)
    suggestions = pe.match_all(pe.load_playbooks(), findings, tech)
    by_fid: dict[int, list] = {}
    for s in suggestions:
        by_fid.setdefault(int(s.finding_id), []).append(s)
    by_path: dict[str, list[dict]] = {}
    for f in findings:
        by_path.setdefault(norm(str(f.get("endpoint_path") or "")), []).append(f)

    print(f"project={PROJECT} scan={SCAN} findings={len(findings)} "
          f"suggestions={len(suggestions)}")

    totals = {"path": [0, 0], "content": [0, 0]}
    misses = []
    print(f"\n{'route':<26} {'kind':<7} {'finding':>7}  result")
    for route, (kind, expected) in EXPECTED.items():
        fs = by_path.get(norm(route), [])
        hits = [(s.playbook_id, round(s.score, 2))
                for f in fs for s in by_fid.get(int(f["id"]), [])
                if s.playbook_id in expected]
        totals[kind][1] += 1
        if hits:
            totals[kind][0] += 1
            print(f"{route:<26} {kind:<7} {len(fs):>7}  OK {sorted(hits)[:2]}")
        else:
            fids = [int(f["id"]) for f in fs]
            other = sorted({(s.playbook_id, round(s.score, 2))
                            for fid in fids for s in by_fid.get(fid, [])})
            misses.append((route, kind, len(fs), other[:3]))
            print(f"{route:<26} {kind:<7} {len(fs):>7}  -- other={other[:3]}")

    print("\nrecall:",
          {k: f"{v[0]}/{v[1]}" for k, v in totals.items()},
          f"path-anchored={totals['path'][0]}/{totals['path'][1]}")

    print("\nnegative routes (any specific suggestion is an FP):")
    for route in NEGATIVE:
        fs = by_path.get(norm(route), [])
        got = sorted({(s.playbook_id, round(s.score, 2))
                      for f in fs for s in by_fid.get(int(f["id"]), [])})
        print(f"  {route:<24} findings={len(fs):<2} suggestions={got or 'none'}")

    expected_ids = {pid for _, ids in EXPECTED.values() for pid in ids}
    print("\nsuggestions that are not one of the planted expectations:")
    for s in suggestions:
        if s.playbook_id in expected_ids:
            continue
        print(f"  #{s.finding_id} {str(s.finding_value)[:42]:<44} "
              f"{s.playbook_id[:40]}:{s.score:.2f}")

    if misses:
        print("\nmisses:")
        for route, kind, n, other in misses:
            print(f"  {route:<26} {kind:<7} findings={n:<2} other={other}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
