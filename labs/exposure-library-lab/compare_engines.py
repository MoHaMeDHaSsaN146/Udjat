"""Before/after the anchor-specificity calibration, on the exposure lab.

The baseline engine is read from a git revision (default: the committed
redesign, 242e157) and imported under a private module name, exactly like
labs/matcher_redesign/compare.py. Both engines run the real match_all path on
the SAME stored findings, so the only variable is the scoring code.

Usage:
    python labs/exposure-library-lab/compare_engines.py [project] [rev]
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

_gt_spec = importlib.util.spec_from_file_location(
    "exposure_ground_truth", Path(__file__).with_name("ground_truth.py"))
_gt = importlib.util.module_from_spec(_gt_spec)
_gt_spec.loader.exec_module(_gt)

PROJECT = sys.argv[1] if len(sys.argv) > 1 else _gt.PROJECT
REV = sys.argv[2] if len(sys.argv) > 2 else "242e157"
SNAPSHOT = Path(__file__).with_name("_baseline_engine.py")


def baseline():
    if not SNAPSHOT.exists():
        src = subprocess.run(["git", "show", f"{REV}:app/playbook_engine.py"],
                             cwd=ROOT, capture_output=True, text=True,
                             check=True)
        SNAPSHOT.write_text(src.stdout, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("_baseline_engine", SNAPSHOT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_baseline_engine"] = mod
    spec.loader.exec_module(mod)
    mod.Playbook.model_rebuild(_types_namespace=vars(mod))
    return mod


def norm(path: str) -> str:
    path = (path or "").strip().lower()
    return path.rstrip("/") if len(path) > 1 else path


def run(engine, findings, tech):
    sugg = engine.match_all(engine.load_playbooks(), findings, tech)
    by_fid: dict[int, list] = {}
    for s in sugg:
        by_fid.setdefault(int(s.finding_id), []).append(s)
    return sugg, by_fid


def table(name, findings, sugg, by_fid):
    by_path: dict[str, list[dict]] = {}
    for f in findings:
        by_path.setdefault(norm(str(f.get("endpoint_path") or "")), []).append(f)
    totals = {"path": [0, 0], "content": [0, 0]}
    rows = []
    for route, (kind, expected) in _gt.EXPECTED.items():
        fs = by_path.get(norm(route), [])
        hits = [(s.playbook_id, round(s.score, 2))
                for f in fs for s in by_fid.get(int(f["id"]), [])
                if s.playbook_id in expected]
        totals[kind][1] += 1
        totals[kind][0] += bool(hits)
        rows.append((route, kind, hits))
    neg = {}
    for route in _gt.NEGATIVE:
        fs = by_path.get(norm(route), [])
        neg[route] = sorted({(s.playbook_id, round(s.score, 2))
                             for f in fs for s in by_fid.get(int(f["id"]), [])})
    print(f"\n===== {name} ===== suggestions={len(sugg)} "
          f"path={totals['path'][0]}/{totals['path'][1]} "
          f"content={totals['content'][0]}/{totals['content'][1]}")
    for route, kind, hits in rows:
        print(f"  {route:<26} {kind:<7} "
              f"{'OK ' + str(sorted(hits)[:1]) if hits else '--'}")
    print("  negatives:", {k: v for k, v in neg.items()})
    return totals


def main() -> int:
    db_path = ROOT / "projects" / PROJECT / "project.db"
    findings = db.get_scan_findings(db_path, 1)
    tech = pe.service_tech_map(db_path, findings)
    before = run(baseline(), findings, tech)
    after = run(pe, findings, tech)
    table(f"BEFORE ({REV})", findings, *before)
    table("AFTER", findings, *after)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
